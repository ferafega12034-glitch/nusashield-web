import { NextRequest, NextResponse } from 'next/server';
import {
  generateUnifiedChatWithTools,
  UnifiedToolDefinition,
} from '@/lib/ai-provider-server';
import {
  ApiInputValidationError,
  MAX_CHAT_MESSAGE_CHARS,
  safeParseJsonBody,
  sanitizeFindingsInput,
  sanitizeProviderConfigInput,
  sanitizeShortString,
  sanitizeVfsPath,
  sanitizeVirtualFiles,
} from '@/lib/api-validation';
import { AuditFinding, VirtualFile } from '@/lib/types';

const MAX_TOOL_OUTPUT_CHARS = 24_000;

const VFS_TOOLS: UnifiedToolDefinition[] = [
  {
    name: 'listFiles',
    description:
      'Menampilkan daftar seluruh file kode sumber yang berada di dalam Virtual File System (memori ZIP yang diunggah pengguna) beserta ukuran dan jumlah barisnya.',
    parameters: {
      type: 'object',
      properties: {
        directoryFilter: {
          type: 'string',
          description: 'Opsional: filter nama folder atau kosongkan untuk melihat semua file.',
        },
      },
    },
  },
  {
    name: 'readFile',
    description:
      'Membaca isi lengkap dari sebuah file di dalam Virtual File System berdasarkan path file (beserta nomor baris).',
    parameters: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          description:
            'Path file di dalam ZIP, contoh: "backend/auth.js", "backend/pencairan_hibah.js", atau "middleware/sanitize.js".',
        },
      },
      required: ['path'],
    },
  },
  {
    name: 'searchCode',
    description:
      'Mencari kata kunci, nama fungsi, variabel, atau pola kode di seluruh file dalam Virtual File System.',
    parameters: {
      type: 'object',
      properties: {
        keyword: {
          type: 'string',
          description:
            'Kata kunci atau nama fungsi yang ingin dicari, contoh: "sanitizeInput", "saldo_hibah", atau "Object.assign".',
        },
      },
      required: ['keyword'],
    },
  },
  {
    name: 'analyzeBusinessLogic',
    description:
      'Memindai secara mendalam sebuah file atau seluruh proyek di Virtual File System untuk mencari Business Logic Flaws (Race Condition/TOCTOU, Negative Amount Bypass, Mass Assignment, Workflow Step-Skipping) dan potensi Zero-Day Heuristics (Prototype Pollution, Timing Attack, Insecure Deserialization).',
    parameters: {
      type: 'object',
      properties: {
        targetPath: {
          type: 'string',
          description:
            'Path file spesifik (misal "backend/pencairan_hibah.js") atau "ALL" untuk mengaudit seluruh alur logika bisnis di semua file.',
        },
      },
      required: ['targetPath'],
    },
  },
];

function executeVFSTool(
  name: string,
  args: Record<string, unknown>,
  files: VirtualFile[]
): { output: string; summary: string } {
  if (name === 'listFiles') {
    const filter = sanitizeShortString(args.directoryFilter, 120).toLowerCase();
    const matched = files.filter((f) => !filter || f.path.toLowerCase().includes(filter));
    const listText = matched
      .slice(0, 80)
      .map((f) => `- ${f.path} (${f.language}, ${f.lines} baris, ${f.size} bytes)`)
      .join('\n');
    return {
      output: listText || 'Tidak ada file yang cocok.',
      summary: `Menemukan ${matched.length} file di memori VFS`,
    };
  }

  if (name === 'readFile') {
    const rawTarget = typeof args.path === 'string' ? args.path.trim() : '';
    const safeTarget = sanitizeVfsPath(rawTarget);
    if (!safeTarget) {
      return {
        output: 'Path file tidak valid atau ditolak oleh validasi keamanan VFS.',
        summary: 'Path file tidak valid',
      };
    }

    const found =
      files.find((f) => f.path.toLowerCase() === safeTarget.toLowerCase()) ||
      files.find((f) => f.path.toLowerCase().endsWith(`/${safeTarget.toLowerCase()}`));

    if (!found) {
      return {
        output: `File "${safeTarget}" tidak ditemukan. Daftar file tersedia: ${files
          .slice(0, 40)
          .map((f) => f.path)
          .join(', ')}`,
        summary: `File ${safeTarget} tidak ditemukan`,
      };
    }

    const numbered = found.content
      .split('\n')
      .map((line, idx) => `${idx + 1}: ${line}`)
      .join('\n')
      .slice(0, MAX_TOOL_OUTPUT_CHARS);

    return {
      output: `=== ISI FILE: ${found.path} ===\n${numbered}`,
      summary: `Membaca ${found.path} (${found.lines} baris)`,
    };
  }

  if (name === 'searchCode') {
    const keyword = sanitizeShortString(args.keyword, 120);
    if (keyword.length < 2) {
      return {
        output: 'Kata kunci pencarian minimal 2 karakter.',
        summary: 'Kata kunci terlalu pendek',
      };
    }

    const lowerKw = keyword.toLowerCase();
    const hits: string[] = [];

    for (const file of files) {
      const lines = file.content.split('\n');
      for (let idx = 0; idx < lines.length; idx++) {
        if (lines[idx].toLowerCase().includes(lowerKw)) {
          hits.push(`${file.path}:${idx + 1}: ${lines[idx].trim().slice(0, 300)}`);
          if (hits.length >= 35) break;
        }
      }
      if (hits.length >= 35) break;
    }

    return {
      output:
        hits.length > 0
          ? hits.join('\n')
          : `Tidak ditemukan kecocokan untuk kata kunci "${keyword}".`,
      summary: `Ditemukan ${hits.length} baris kode untuk "${keyword}"`,
    };
  }

  if (name === 'analyzeBusinessLogic') {
    const rawTarget = sanitizeShortString(args.targetPath, 240, 'ALL');
    const isAll = rawTarget.toUpperCase() === 'ALL';
    const safeTarget = isAll ? 'ALL' : sanitizeVfsPath(rawTarget);

    if (!isAll && !safeTarget) {
      return {
        output: 'Target path tidak valid atau mengandung segmen traversal terlarang.',
        summary: 'Target path tidak valid',
      };
    }

    const targetFiles = isAll
      ? files.slice(0, 12)
      : files.filter(
          (f) =>
            f.path.toLowerCase() === safeTarget.toLowerCase() ||
            f.path.toLowerCase().includes(safeTarget.toLowerCase())
        );

    let accumulated = '';
    for (const f of targetFiles) {
      const numbered = f.content
        .split('\n')
        .slice(0, 220)
        .map((line, idx) => `${idx + 1}: ${line}`)
        .join('\n');
      const section = `=== AUDIT LOGIKA BISNIS & ZERO-DAY: ${f.path} ===\n${numbered}\n\n`;
      if (accumulated.length + section.length > MAX_TOOL_OUTPUT_CHARS) {
        const remaining = MAX_TOOL_OUTPUT_CHARS - accumulated.length;
        if (remaining > 100) {
          accumulated += section.slice(0, remaining);
        }
        break;
      }
      accumulated += section;
    }

    return {
      output:
        accumulated.trim() ||
        `Tidak ada file yang cocok dengan "${safeTarget}". File tersedia: ${files
          .slice(0, 40)
          .map((f) => f.path)
          .join(', ')}`,
      summary: `Menganalisis alur logika bisnis & heuristik zero-day pada ${targetFiles.length} file`,
    };
  }

  return { output: 'Tool tidak dikenal.', summary: 'Tool tidak dikenal' };
}

export const runtime = 'nodejs';
export const maxDuration = 60;

export async function POST(req: NextRequest) {
  try {
    const body = await safeParseJsonBody<Record<string, unknown>>(req);
    const message = sanitizeShortString(body.message, MAX_CHAT_MESSAGE_CHARS);
    const files = sanitizeVirtualFiles(body.files);
    const findings = sanitizeFindingsInput<AuditFinding>(body.findings);
    const activeFinding = body.activeFinding
      ? sanitizeFindingsInput<AuditFinding>([body.activeFinding])[0]
      : undefined;
    const modelChoice = sanitizeShortString(body.model, 160, 'gemini-4-hydrogen');
    const providerConfig = sanitizeProviderConfigInput(body.providerConfig);

    if (!message) {
      return NextResponse.json({ error: 'Pesan tidak boleh kosong.' }, { status: 400 });
    }

    const systemInstruction = `Anda adalah NusaShield AI Security Copilot & Zero-Day / Business Logic Hunter berbahasa Indonesia.
Anda memiliki akses langsung ke Virtual File System (VFS) dari file ZIP proyek pengguna melalui 4 fungsi (tools):
- listFiles(): Melihat daftar seluruh file di dalam proyek ZIP.
- readFile(path): Membaca isi kode sumber lengkap beserta nomor baris dari file tertentu.
- searchCode(keyword): Mencari pemanggilan fungsi, middleware, atau variabel lintas file.
- analyzeBusinessLogic(targetPath): Menginspeksi alur logika bisnis (Race Condition TOCTOU, Negative Amount Bypass, Mass Assignment, Workflow Step-Skipping, KYC Bypass) serta heuristik Zero-Day (Prototype Pollution, Timing Attack, Deserialization) pada satu atau seluruh file VFS.

Daftar file di VFS saat ini: ${files.map((f) => f.path).join(', ')}.
Ringkasan temuan celah keamanan proyek (${findings.length} temuan):
${findings
  .slice(0, 40)
  .map(
    (f) =>
      `- [${f.id}] [${f.engine}] ${f.severity}: ${f.title} di ${f.filePath}:${f.lineStart} (${f.cwe})`
  )
  .join('\n')}
${
  activeFinding
    ? `\nCelah yang sedang dipilih pengguna di layar: [${activeFinding.id}] ${activeFinding.title} pada ${activeFinding.filePath} baris ${activeFinding.lineStart}.`
    : ''
}

INSTRUKSI PENTING:
1. Apabila pengguna meminta pencarian celah Business Logic, Race Condition, Zero-Day, atau hubungan antar file, WAJIB panggil tool analyzeBusinessLogic, readFile, atau searchCode terlebih dahulu untuk memeriksa bukti nyata di kode sumber!
2. Jawab selalu secara defensif dalam Bahasa Indonesia yang jelas, mengutip nama file dan nomor baris secara akurat, menjelaskan skenario kelemahan logika bisnisnya, serta memberikan kode perbaikan (secure patch) yang tahan terhadap eksploitasi.`;

    const result = await generateUnifiedChatWithTools({
      providerConfig,
      modelFallback: modelChoice,
      systemInstruction,
      userMessage: message,
      toolDefinitions: VFS_TOOLS,
      executeTool: (name, args) => executeVFSTool(name, args, files),
    });

    return NextResponse.json({
      reply: result.reply,
      toolCalls: result.toolCalls,
      providerUsed: result.providerUsed,
    });
  } catch (error: unknown) {
    if (error instanceof ApiInputValidationError) {
      return NextResponse.json({ error: error.message }, { status: error.status });
    }
    const rawMsg =
      error instanceof Error ? error.message : 'Gagal menghubungi AI Security Copilot.';
    return NextResponse.json(
      { error: sanitizeShortString(rawMsg, 350, 'Gagal menghubungi AI Security Copilot.') },
      { status: 500 }
    );
  }
}

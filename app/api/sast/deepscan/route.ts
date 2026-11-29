import { NextRequest, NextResponse } from 'next/server';
import { Type } from '@google/genai';
import { generateUnifiedJson } from '@/lib/ai-provider-server';
import {
  ApiInputValidationError,
  safeParseJsonBody,
  sanitizeFindingsInput,
  sanitizeProviderConfigInput,
  sanitizeShortString,
  sanitizeVfsPath,
  sanitizeVirtualFiles,
} from '@/lib/api-validation';
import { AuditFinding, DeepScanAnalysis } from '@/lib/types';

export const runtime = 'nodejs';
export const maxDuration = 60;

export async function POST(req: NextRequest) {
  try {
    const body = await safeParseJsonBody<Record<string, unknown>>(req);
    const findingList = sanitizeFindingsInput<AuditFinding>(body.finding ? [body.finding] : []);
    const finding = findingList[0];
    const files = sanitizeVirtualFiles(body.files);
    const modelChoice = sanitizeShortString(body.model, 160, 'gemini-4-hydrogen');
    const providerConfig = sanitizeProviderConfigInput(body.providerConfig);

    if (!finding) {
      return NextResponse.json({ error: 'Data celah keamanan tidak ditemukan.' }, { status: 400 });
    }

    const projectContext = files
      .slice(0, 12)
      .map(
        (f) =>
          `=== FILE: ${f.path} (${f.lines} baris) ===\n${f.content
            .split('\n')
            .slice(0, 220)
            .map((line, i) => `${i + 1}: ${line}`)
            .join('\n')}`
      )
      .join('\n\n');

    const prompt = `Lakukan Analisis Mendalam (Cross-File Source-to-Sink Taint Analysis) untuk celah keamanan berikut di dalam memori proyek ZIP:

Celah: ${finding.title} (${finding.cwe} / ${finding.owasp})
File Target: ${finding.filePath} (Baris ${finding.lineStart}-${finding.lineEnd})
Potongan Kode Rentan:
${finding.vulnerableCode}

Berikut adalah seluruh file kode sumber terkait di dalam Virtual File System proyek:
${projectContext}

Tugas Anda:
1. Lacak dari mana input berasal (taintSource) hingga mencapai fungsi berbahaya (taintSink).
2. Periksa lintas file (misalnya apakah middleware sanitasi atau verifikasi kepemilikan di file lain benar-benar dipanggil atau terlewat).
3. Berikan bukti jejak aliran data (propagationPath) beserta nomor baris dan potongan kode.
4. Tetapkan verdict ("RENTAN (TERBUKTI EXPLOITABLE)", "TERSANITASI PARSIAL", atau "AMAN (FALSE POSITIVE)").`;

    const jsonShapeHint = `{
  "taintSource": "string",
  "taintSink": "string",
  "propagationPath": [
    { "file": "string", "line": 12, "step": "string", "snippet": "string" }
  ],
  "sanitizationStatus": "string",
  "verdict": "RENTAN (TERBUKTI EXPLOITABLE) | TERSANITASI PARSIAL | AMAN (FALSE POSITIVE)",
  "crossFileProof": "string",
  "recommendedFix": "string"
}`;

    const { data: rawJson, providerUsed } = await generateUnifiedJson<Record<string, unknown>>({
      providerConfig,
      modelFallback: modelChoice,
      prompt,
      jsonShapeHint,
      geminiResponseSchema: {
        type: Type.OBJECT,
        properties: {
          taintSource: { type: Type.STRING },
          taintSink: { type: Type.STRING },
          propagationPath: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                file: { type: Type.STRING },
                line: { type: Type.INTEGER },
                step: { type: Type.STRING },
                snippet: { type: Type.STRING },
              },
              required: ['file', 'line', 'step', 'snippet'],
            },
          },
          sanitizationStatus: { type: Type.STRING },
          verdict: { type: Type.STRING },
          crossFileProof: { type: Type.STRING },
          recommendedFix: { type: Type.STRING },
        },
        required: [
          'taintSource',
          'taintSink',
          'propagationPath',
          'sanitizationStatus',
          'verdict',
          'crossFileProof',
          'recommendedFix',
        ],
      },
    });

    const validVerdict =
      rawJson.verdict === 'AMAN (FALSE POSITIVE)' || rawJson.verdict === 'TERSANITASI PARSIAL'
        ? rawJson.verdict
        : 'RENTAN (TERBUKTI EXPLOITABLE)';

    const rawPath = Array.isArray(rawJson.propagationPath) ? rawJson.propagationPath : [];
    const safePropagationPath: DeepScanAnalysis['propagationPath'] = rawPath
      .slice(0, 15)
      .filter((step): step is Record<string, unknown> => Boolean(step && typeof step === 'object'))
      .map((step) => {
        const rawLine = Number(step.line);
        const safeLine =
          Number.isFinite(rawLine) && rawLine >= 1
            ? Math.min(100_000, Math.floor(rawLine))
            : 1;
        return {
          file:
            sanitizeVfsPath(step.file) ||
            sanitizeShortString(step.file, 200, finding.filePath),
          line: safeLine,
          step: sanitizeShortString(step.step, 500, 'Alur data diteruskan tanpa sanitasi.'),
          snippet: sanitizeShortString(step.snippet, 800, ''),
        };
      });

    const result: DeepScanAnalysis = {
      taintSource: sanitizeShortString(rawJson.taintSource, 400, 'Input HTTP Pengguna'),
      taintSink: sanitizeShortString(
        rawJson.taintSink,
        400,
        `${finding.filePath}:${finding.lineStart}`
      ),
      propagationPath: safePropagationPath,
      sanitizationStatus: sanitizeShortString(
        rawJson.sanitizationStatus,
        600,
        'Input mencapai sink tanpa melewati fungsi sanitasi aktif.'
      ),
      verdict: validVerdict,
      crossFileProof: sanitizeShortString(
        rawJson.crossFileProof,
        2000,
        'Hasil pelacakan lintas file membuktikan tidak ada filter aktif pada alur eksekusi.'
      ),
      recommendedFix: sanitizeShortString(rawJson.recommendedFix, 4000, finding.securePatch),
      analyzedAt: `${new Date().toLocaleTimeString('id-ID')} · ${providerUsed}`,
    };

    return NextResponse.json({ deepScanResult: result, providerUsed });
  } catch (error: unknown) {
    if (error instanceof ApiInputValidationError) {
      return NextResponse.json({ error: error.message }, { status: error.status });
    }
    const rawMsg =
      error instanceof Error ? error.message : 'Gagal menjalankan Deep Scan Taint Analysis.';
    return NextResponse.json(
      { error: sanitizeShortString(rawMsg, 350, 'Gagal menjalankan Deep Scan Taint Analysis.') },
      { status: 500 }
    );
  }
}

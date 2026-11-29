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
import { AuditFinding, FindingCategory, SeverityLevel } from '@/lib/types';

export const runtime = 'nodejs';
export const maxDuration = 60;

export async function POST(req: NextRequest) {
  try {
    const body = await safeParseJsonBody<Record<string, unknown>>(req);
    const files = sanitizeVirtualFiles(body.files);
    const existingFindings = sanitizeFindingsInput<AuditFinding>(body.existingFindings);
    const modelChoice = sanitizeShortString(body.model, 160, 'gemini-4-hydrogen');
    const providerConfig = sanitizeProviderConfigInput(body.providerConfig);

    if (files.length === 0) {
      return NextResponse.json(
        { error: 'Tidak ada file di Virtual File System untuk dipindai.' },
        { status: 400 }
      );
    }

    const vfsFullCode = files
      .slice(0, 10)
      .map(
        (f) =>
          `=== FILE: ${f.path} (${f.language}, ${f.lines} baris) ===\n${f.content
            .split('\n')
            .slice(0, 220)
            .map((line, i) => `${i + 1}: ${line}`)
            .join('\n')}`
      )
      .join('\n\n');

    const existingSummary = existingFindings
      .slice(0, 60)
      .map((f) => `- [${f.id}] ${f.title} (${f.filePath}:${f.lineStart})`)
      .join('\n');

    const prompt = `Anda adalah Autonomous Zero-Day & Business Logic Security Hunter pada NusaShield AI-SAST.
Tugas Anda adalah melakukan audit semantik mendalam lintas file di dalam Virtual File System untuk menemukan celah keamanan tingkat lanjut yang BELUM tercatat pada daftar temuan berikut:
${existingSummary || '(Belum ada temuan)'}

Fokuskan pencarian Anda pada:
1. Business Logic Flaws (Logic Flaws):
   - Ketiadaan verifikasi prasyarat bisnis (contoh: pencairan dana hibah tanpa memeriksa status KYC === 'VERIFIED' atau tanpa batas plafon).
   - Race Condition / Time-of-Check to Time-of-Use (TOCTOU) & Double-Spending.
   - Manipulasi kuantitas/nominal negatif, pembulatan desimal, atau replay klaim voucher/kupon.
   - Mass Assignment / Broken Object Property Level Authorization (BOPLA).
2. Potensi Zero-Day / Unknown Code Weaknesses:
   - Prototype Pollution pada penggabungan objek dinamis.
   - Timing Side-Channel pada perbandingan token/HMAC/kriptografi.
   - Ketidakkonsistenan middleware antara file definisi dan route handler.

Berikut adalah seluruh kode sumber di Virtual File System:
${vfsFullCode}

Temukan 2 hingga 4 celah Business Logic atau Zero-Day Heuristic paling kritis beserta lokasi file, nomor baris, CWE, dampak risiko, dan kode perbaikan defensif (securePatch).`;

    const jsonShapeHint = `{
  "hunterSummary": "string (Bahasa Indonesia)",
  "newFindings": [
    {
      "title": "string",
      "category": "BUSINESS_LOGIC | ZERO_DAY_HEURISTIC",
      "severity": "Critical | High | Medium | Low",
      "cwe": "CWE-XXX",
      "owasp": "A04:2021 - Insecure Design",
      "cvssScore": 8.5,
      "filePath": "string",
      "lineStart": 10,
      "lineEnd": 15,
      "vulnerableCode": "string",
      "securePatch": "string",
      "description": "string",
      "exploitationImpact": "string",
      "remediationSteps": "string",
      "aiTriageReasoning": "string"
    }
  ]
}`;

    const { data: parsed, providerUsed } = await generateUnifiedJson<{
      hunterSummary?: string;
      newFindings?: Array<Record<string, unknown>>;
    }>({
      providerConfig,
      modelFallback: modelChoice,
      prompt,
      jsonShapeHint,
      geminiResponseSchema: {
        type: Type.OBJECT,
        properties: {
          hunterSummary: {
            type: Type.STRING,
            description: 'Ringkasan hasil perburuan AI Zero-Day & Business Logic.',
          },
          newFindings: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                title: { type: Type.STRING },
                category: { type: Type.STRING },
                severity: { type: Type.STRING },
                cwe: { type: Type.STRING },
                owasp: { type: Type.STRING },
                cvssScore: { type: Type.NUMBER },
                filePath: { type: Type.STRING },
                lineStart: { type: Type.INTEGER },
                lineEnd: { type: Type.INTEGER },
                vulnerableCode: { type: Type.STRING },
                securePatch: { type: Type.STRING },
                description: { type: Type.STRING },
                exploitationImpact: { type: Type.STRING },
                remediationSteps: { type: Type.STRING },
                aiTriageReasoning: { type: Type.STRING },
              },
              required: [
                'title',
                'category',
                'severity',
                'cwe',
                'owasp',
                'filePath',
                'lineStart',
                'vulnerableCode',
                'securePatch',
                'description',
                'exploitationImpact',
                'remediationSteps',
                'aiTriageReasoning',
              ],
            },
          },
        },
        required: ['hunterSummary', 'newFindings'],
      },
    });

    const rawList = Array.isArray(parsed.newFindings) ? parsed.newFindings.slice(0, 8) : [];

    const discovered: AuditFinding[] = rawList.map(
      (item: Record<string, unknown>, idx: number) => {
        const sev: SeverityLevel =
          item.severity === 'Critical' ||
          item.severity === 'High' ||
          item.severity === 'Medium' ||
          item.severity === 'Low'
            ? item.severity
            : 'High';

        const cat: FindingCategory =
          item.category === 'ZERO_DAY_HEURISTIC' ? 'ZERO_DAY_HEURISTIC' : 'BUSINESS_LOGIC';

        const rawStart = Number(item.lineStart);
        const lineStart =
          Number.isFinite(rawStart) && rawStart >= 1
            ? Math.min(100_000, Math.floor(rawStart))
            : 1;
        const rawEnd = Number(item.lineEnd);
        const lineEnd =
          Number.isFinite(rawEnd) && rawEnd >= lineStart
            ? Math.min(100_000, Math.floor(rawEnd))
            : lineStart + 4;

        const rawCvss = Number(item.cvssScore);
        const cvssScore = Number.isFinite(rawCvss) ? Math.min(10, Math.max(0, rawCvss)) : 8.5;

        const safeFilePath =
          sanitizeVfsPath(item.filePath) ||
          files[0]?.path ||
          'backend/pencairan_hibah.js';

        return {
          id: `HUNT-${Date.now().toString().slice(-3)}-${idx + 1}`,
          engine: 'AI_ZERO_DAY_HUNTER',
          category: cat,
          ruleId: `AI-HUNTER-${cat}`,
          title: sanitizeShortString(
            item.title,
            240,
            'AI Zero-Day & Business Logic Discovery'
          ),
          severity: sev,
          cwe: sanitizeShortString(item.cwe, 32, 'CWE-840'),
          owasp: sanitizeShortString(
            item.owasp,
            120,
            'A04:2021 - Insecure Design (Business Logic)'
          ),
          cvssScore,
          filePath: safeFilePath,
          lineStart,
          lineEnd,
          vulnerableCode: sanitizeShortString(item.vulnerableCode, 4000, ''),
          baselinePatch: sanitizeShortString(item.securePatch, 4000, ''),
          securePatch: sanitizeShortString(item.securePatch, 4000, ''),
          description: sanitizeShortString(item.description, 2000, ''),
          exploitationImpact: sanitizeShortString(item.exploitationImpact, 2000, ''),
          remediationSteps: sanitizeShortString(item.remediationSteps, 2000, ''),
          isFalsePositive: false,
          confidence: 'High',
          verificationStatus: 'verified',
          aiTriageReasoning: sanitizeShortString(
            item.aiTriageReasoning,
            2000,
            `Ditemukan secara otonom oleh ${providerUsed}.`
          ),
        };
      }
    );

    const hunterSummary = sanitizeShortString(parsed.hunterSummary, 1500);

    return NextResponse.json({
      providerUsed,
      hunterSummary: hunterSummary
        ? `[${providerUsed}] ${hunterSummary}`
        : `[${providerUsed}] Berhasil mengidentifikasi ${discovered.length} celah Business Logic & Zero-Day baru.`,
      newFindings: discovered,
    });
  } catch (error: unknown) {
    if (error instanceof ApiInputValidationError) {
      return NextResponse.json({ error: error.message }, { status: error.status });
    }
    const rawMsg =
      error instanceof Error
        ? error.message
        : 'Gagal menjalankan AI Zero-Day & Business Logic Hunter.';
    return NextResponse.json(
      {
        error: sanitizeShortString(
          rawMsg,
          350,
          'Gagal menjalankan AI Zero-Day & Business Logic Hunter.'
        ),
      },
      { status: 500 }
    );
  }
}

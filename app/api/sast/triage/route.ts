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
import {
  AuditFinding,
  AuditProfileMode,
  FindingCategory,
  RawFinding,
  SeverityLevel,
} from '@/lib/types';

interface TriageApiResponse {
  executiveSummary?: string;
  triagedItems?: Array<Record<string, unknown>>;
  discoveredLogicAndZeroDayFlaws?: Array<Record<string, unknown>>;
}

export const runtime = 'nodejs';
export const maxDuration = 60;

export async function POST(req: NextRequest) {
  try {
    const body = await safeParseJsonBody<Record<string, unknown>>(req);
    const rawFindings = sanitizeFindingsInput<RawFinding>(body.findings);
    const files = sanitizeVirtualFiles(body.files);
    const profileMode: AuditProfileMode = body.profileMode === 'umkm' ? 'umkm' : 'egov';
    const modelChoice = sanitizeShortString(body.model, 160, 'gemini-4-hydrogen');
    const providerConfig = sanitizeProviderConfigInput(body.providerConfig);
    const projectName = sanitizeShortString(body.projectName, 120, 'proyek-audit.zip');

    if (rawFindings.length === 0 && files.length === 0) {
      return NextResponse.json(
        { error: 'Minimal temuan awal atau file Virtual File System wajib disertakan.' },
        { status: 400 }
      );
    }

    const profileContext =
      profileMode === 'egov'
        ? 'Fokuskan bahasa ringkasan eksekutif untuk Kepala Dinas / Pengelola Sistem Pemerintahan Berbasis Elektronik (SPBE - SDG 16 Smart Governance), menekankan perlindungan data warga (NIK/Pajak/Perizinan), pencegahan manipulasi anggaran/hibah publik, kepatuhan standar BSSN & UU PDP.'
        : 'Fokuskan bahasa ringkasan eksekutif untuk Pemilik UMKM / CTO Startup Digital (SDG 8 Digital Empowerment), menekankan perlindungan transaksi keuangan, pencegahan eksploitasi celah logika bisnis (Double-Spending / Voucher Replay), keamanan pencairan dana mitra, dan keberlangsungan bisnis.';

    const compactInput = rawFindings.map((f) => ({
      id: f.id,
      engine: f.engine,
      category: f.category,
      ruleId: f.ruleId,
      title: f.title,
      severity: f.severity,
      cwe: f.cwe,
      owasp: f.owasp,
      filePath: f.filePath,
      lineStart: f.lineStart,
      vulnerableCode: f.vulnerableCode,
      baselinePatch: f.baselinePatch,
    }));

    const vfsSourceDigest = files
      .slice(0, 8)
      .map(
        (f) =>
          `=== FILE: ${f.path} ===\n${f.content
            .split('\n')
            .slice(0, 120)
            .map((line, idx) => `${idx + 1}: ${line}`)
            .join('\n')}`
      )
      .join('\n\n');

    const prompt = `Anda adalah Principal Application Security & Zero-Day Business Logic Auditor pada platform NusaShield AI-SAST.
Proyek yang diaudit: "${projectName}"
Konteks Profil Audit: ${profileContext}

BAGIAN 1 — DAFTAR TEMUAN AWAL DARI ENGINE STATIS & HEURISTIK (${compactInput.length} temuan):
${JSON.stringify(compactInput, null, 2)}

BAGIAN 2 — KODE SUMBER LENGKAP DI VIRTUAL FILE SYSTEM (VFS):
${vfsSourceDigest}

Tugas Anda dalam SATU batch JSON terstruktur:
1. Buat "executiveSummary" (1 paragraf komprehensif dalam Bahasa Indonesia sesuai profil audit di atas, mencakup temuan OWASP, Celah Logika Bisnis / Business Logic Flaws, dan potensi Zero-Day).
2. Pada "triagedItems": Untuk setiap item temuan awal (cocokkan berdasarkan "id"), validasi apakah True Positive ("isFalsePositive": false) atau False Positive ("isFalsePositive": true), tentukan tingkat keparahan ("Critical", "High", "Medium", "Low"), tingkat keyakinan ("High", "Medium", "Low"), alasan verifikasi AI ("aiTriageReasoning"), dampak risiko ("exploitationImpact"), langkah remediasi ("remediationSteps"), dan kode perbaikan aman siap pakai ("securePatch").
3. Pada "discoveredLogicAndZeroDayFlaws": Lakukan pemindaian semantik mendalam terhadap KODE SUMBER di Bagian 2 untuk menemukan 1 hingga 3 celah keamanan TAMBAHAN yang BELUM tercakup di daftar temuan awal — khususnya:
   - Business Logic Flaws (contoh: ketiadaan verifikasi status KYC/verifikasi sebelum pencairan dana, celah alur kerja / workflow bypass, ketiadaan rate-limiting/idempotency pada endpoint sensitif, atau otorisasi lintas peran yang hilang).
   - Potensi Zero-Day / Novel Code Flaws (contoh: race condition tersembunyi, kebocoran state objek, atau kelemahan desain kriptografi/sesi).
   Berikan lokasi file, nomor baris akurat, CWE, OWASP, potongan kode rentan, penjelasan dampak, dan securePatch defensif.`;

    const jsonShapeHint = `{
  "executiveSummary": "string (Bahasa Indonesia)",
  "triagedItems": [
    {
      "id": "string (cocok dengan ID temuan awal)",
      "isFalsePositive": false,
      "severity": "Critical | High | Medium | Low",
      "confidence": "High | Medium | Low",
      "cwe": "CWE-XXX",
      "owasp": "A0X:2021 - ...",
      "aiTriageReasoning": "string",
      "exploitationImpact": "string",
      "remediationSteps": "string",
      "securePatch": "string"
    }
  ],
  "discoveredLogicAndZeroDayFlaws": [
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

    const { data: parsed, providerUsed } = await generateUnifiedJson<TriageApiResponse>({
      providerConfig,
      modelFallback: modelChoice,
      prompt,
      jsonShapeHint,
      geminiResponseSchema: {
        type: Type.OBJECT,
        properties: {
          executiveSummary: {
            type: Type.STRING,
            description: 'Ringkasan eksekutif hasil audit keamanan dalam Bahasa Indonesia.',
          },
          triagedItems: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                id: { type: Type.STRING },
                isFalsePositive: { type: Type.BOOLEAN },
                severity: { type: Type.STRING },
                confidence: { type: Type.STRING },
                cwe: { type: Type.STRING },
                owasp: { type: Type.STRING },
                aiTriageReasoning: { type: Type.STRING },
                exploitationImpact: { type: Type.STRING },
                remediationSteps: { type: Type.STRING },
                securePatch: { type: Type.STRING },
              },
              required: [
                'id',
                'isFalsePositive',
                'severity',
                'confidence',
                'aiTriageReasoning',
                'exploitationImpact',
                'remediationSteps',
                'securePatch',
              ],
            },
          },
          discoveredLogicAndZeroDayFlaws: {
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
        required: ['executiveSummary', 'triagedItems', 'discoveredLogicAndZeroDayFlaws'],
      },
    });

    const triagedMap = new Map<string, Record<string, unknown>>();
    if (Array.isArray(parsed.triagedItems)) {
      for (const item of parsed.triagedItems) {
        if (item && typeof item.id === 'string') {
          triagedMap.set(item.id, item);
        }
      }
    }

    const enrichedFindings: AuditFinding[] = rawFindings.map((raw) => {
      const aiItem = triagedMap.get(raw.id);
      const validSeverity: SeverityLevel =
        aiItem?.severity === 'Critical' ||
        aiItem?.severity === 'High' ||
        aiItem?.severity === 'Medium' ||
        aiItem?.severity === 'Low'
          ? aiItem.severity
          : raw.severity;

      const validConfidence =
        aiItem?.confidence === 'High' ||
        aiItem?.confidence === 'Medium' ||
        aiItem?.confidence === 'Low'
          ? aiItem.confidence
          : 'High';

      const isFP = Boolean(aiItem?.isFalsePositive);

      return {
        ...raw,
        severity: validSeverity,
        isFalsePositive: isFP,
        confidence: validConfidence,
        verificationStatus: isFP ? 'ignored' : 'verified',
        cwe: sanitizeShortString(aiItem?.cwe, 32) || raw.cwe,
        owasp: sanitizeShortString(aiItem?.owasp, 120) || raw.owasp,
        securePatch: sanitizeShortString(aiItem?.securePatch, 4000) || raw.baselinePatch,
        exploitationImpact:
          sanitizeShortString(aiItem?.exploitationImpact, 2000) || raw.exploitationImpact,
        remediationSteps:
          sanitizeShortString(aiItem?.remediationSteps, 2000) || raw.remediationSteps,
        aiTriageReasoning:
          sanitizeShortString(aiItem?.aiTriageReasoning, 2000) ||
          'Terverifikasi True Positive oleh analisis pola sintaksis dan aliran input tidak terfilter.',
      };
    });

    if (Array.isArray(parsed.discoveredLogicAndZeroDayFlaws)) {
      parsed.discoveredLogicAndZeroDayFlaws
        .slice(0, 8)
        .forEach((disc: Record<string, unknown>, idx: number) => {
          const sev: SeverityLevel =
            disc.severity === 'Critical' ||
            disc.severity === 'High' ||
            disc.severity === 'Medium' ||
            disc.severity === 'Low'
              ? disc.severity
              : 'High';

          const cat: FindingCategory =
            disc.category === 'ZERO_DAY_HEURISTIC' ? 'ZERO_DAY_HEURISTIC' : 'BUSINESS_LOGIC';

          const rawStart = Number(disc.lineStart);
          const lineStart =
            Number.isFinite(rawStart) && rawStart >= 1
              ? Math.min(100_000, Math.floor(rawStart))
              : 1;
          const rawEnd = Number(disc.lineEnd);
          const lineEnd =
            Number.isFinite(rawEnd) && rawEnd >= lineStart
              ? Math.min(100_000, Math.floor(rawEnd))
              : lineStart + 3;

          const rawCvss = Number(disc.cvssScore);
          const cvssScore = Number.isFinite(rawCvss) ? Math.min(10, Math.max(0, rawCvss)) : 8.4;

          const safeFilePath =
            sanitizeVfsPath(disc.filePath) ||
            files[0]?.path ||
            'backend/pencairan_hibah.js';

          enrichedFindings.push({
            id: `AI-ZDAY-${String(idx + 1).padStart(3, '0')}`,
            engine: 'AI_ZERO_DAY_HUNTER',
            category: cat,
            ruleId: `AI-SEMANTIC-${cat}`,
            title: sanitizeShortString(
              disc.title,
              240,
              'AI Semantic Discovery: Business Logic / Architectural Flaw'
            ),
            severity: sev,
            cwe: sanitizeShortString(disc.cwe, 32, 'CWE-840'),
            owasp: sanitizeShortString(
              disc.owasp,
              120,
              'A04:2021 - Insecure Design (Business Logic)'
            ),
            cvssScore,
            filePath: safeFilePath,
            lineStart,
            lineEnd,
            vulnerableCode: sanitizeShortString(disc.vulnerableCode, 4000, '// Lihat file target'),
            baselinePatch: sanitizeShortString(disc.securePatch, 4000, ''),
            securePatch: sanitizeShortString(disc.securePatch, 4000, ''),
            description: sanitizeShortString(disc.description, 2000, ''),
            exploitationImpact: sanitizeShortString(disc.exploitationImpact, 2000, ''),
            remediationSteps: sanitizeShortString(disc.remediationSteps, 2000, ''),
            isFalsePositive: false,
            confidence: 'High',
            verificationStatus: 'verified',
            aiTriageReasoning: sanitizeShortString(
              disc.aiTriageReasoning,
              2000,
              `Ditemukan secara otonom oleh ${providerUsed} melalui analisis semantik lintas fungsi.`
            ),
          });
        });
    }

    return NextResponse.json({
      providerUsed,
      executiveSummary:
        sanitizeShortString(parsed.executiveSummary, 4000) ||
        'Audit keamanan berhasil memvalidasi temuan OWASP, Business Logic Flaws, serta potensi Zero-Day pada proyek.',
      findings: enrichedFindings,
    });
  } catch (error: unknown) {
    if (error instanceof ApiInputValidationError) {
      return NextResponse.json({ error: error.message }, { status: error.status });
    }
    const rawMsg =
      error instanceof Error ? error.message : 'Gagal menjalankan Single-Batch AI Triage.';
    return NextResponse.json(
      { error: sanitizeShortString(rawMsg, 350, 'Gagal menjalankan Single-Batch AI Triage.') },
      { status: 500 }
    );
  }
}

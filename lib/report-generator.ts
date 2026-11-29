import { AuditFinding, AuditHistoryRecord, AuditProfileMode } from './types';

export function sanitizeReportFilename(rawName: string): string {
  const withoutExt = String(rawName || 'proyek-audit').replace(/\.zip$/i, '');
  const safe = withoutExt
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/\.{2,}/g, '.')
    .replace(/^[-_.]+|[-_.]+$/g, '')
    .slice(0, 64);
  return safe || 'proyek-audit';
}

function escapeInlineMarkdown(raw: unknown): string {
  return String(raw ?? '')
    .replace(/[\x00-\x1F\x7F]/g, ' ')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/([\\`*_{}[\]()#+\-!|])/g, '\\$1')
    .replace(/\s+/g, ' ')
    .trim();
}

function escapeBlockMarkdown(raw: unknown): string {
  return String(raw ?? '')
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\[([^\]]*)\]\(\s*(?:javascript|data|vbscript):[^)]*\)/gi, '[$1](#blocked)')
    .trim();
}

function wrapSafeCodeBlock(code: unknown): string {
  const text = String(code ?? '').replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');
  const backtickRuns = text.match(/`+/g) || [];
  const maxRun = backtickRuns.reduce((max, run) => Math.max(max, run.length), 2);
  const fence = '`'.repeat(Math.max(3, maxRun + 1));
  return `${fence}\n${text}\n${fence}`;
}

export function generateMarkdownReport(params: {
  projectName: string;
  profileMode: AuditProfileMode;
  securityScore: number;
  executiveSummary: string;
  findings: AuditFinding[];
  auditorName: string;
  organization: string;
}): string {
  const {
    projectName,
    profileMode,
    securityScore,
    executiveSummary,
    findings,
    auditorName,
    organization,
  } = params;

  const verifiedFindings = findings.filter(
    (f) => !f.isFalsePositive && f.verificationStatus !== 'ignored'
  );

  const counts = {
    Critical: verifiedFindings.filter((f) => f.severity === 'Critical').length,
    High: verifiedFindings.filter((f) => f.severity === 'High').length,
    Medium: verifiedFindings.filter((f) => f.severity === 'Medium').length,
    Low: verifiedFindings.filter((f) => f.severity === 'Low').length,
  };

  const targetAudienceLabel =
    profileMode === 'egov'
      ? 'Kepala Dinas Komunikasi & Informatika / Pengelola SPBE (SDG 16 - Smart Governance)'
      : 'Pemilik Usaha / CTO UMKM & Startup Digital (SDG 8 - Digital Empowerment)';

  const complianceNote =
    profileMode === 'egov'
      ? 'Laporan ini disusun mengacu pada pedoman keamanan aplikasi Sistem Pemerintahan Berbasis Elektronik (Perpres No. 95 Tahun 2018), Standar Keamanan BSSN, OWASP Top 10:2021, serta Undang-Undang Pelindungan Data Pribadi (UU No. 27 Tahun 2022).'
      : 'Laporan ini disusun untuk mengamankan transaksi bisnis digital, melindungi data pelanggan UMKM, menjaga integritas pembayaran, dan mencegah kerugian akibat eksploitasi siber sesuai standar OWASP Top 10:2021.';

  const findingDetails = verifiedFindings
    .map(
      (f, idx) => `### ${idx + 1}. [${escapeInlineMarkdown(f.severity.toUpperCase())}] ${escapeInlineMarkdown(f.title)}

- **ID Temuan:** ${escapeInlineMarkdown(f.id)} · **Engine:** ${escapeInlineMarkdown(f.engine)}
- **Klasifikasi:** ${escapeInlineMarkdown(f.cwe)} · ${escapeInlineMarkdown(f.owasp)} · **CVSS v3.1:** ${f.cvssScore.toFixed(1)}
- **Lokasi File:** ${escapeInlineMarkdown(f.filePath)} (Baris ${f.lineStart}–${f.lineEnd})
- **Status Verifikasi:** Terverifikasi Valid (True Positive)

#### Deskripsi Kerentanan
${escapeBlockMarkdown(f.description)}

#### Dampak Eksploitasi & Bukti Konsep (PoC Singkat)
${escapeBlockMarkdown(f.exploitationImpact)}

#### Potongan Kode Rentan (Vulnerable Code)
${wrapSafeCodeBlock(f.vulnerableCode)}

#### Rekomendasi Kode Aman (Secure Patch AI)
${wrapSafeCodeBlock(f.securePatch)}

#### Langkah Remediasi Teknis
${escapeBlockMarkdown(f.remediationSteps)}
${
  f.deepScanResult
    ? `\n#### Jejak Taint Analysis Lintas File (Deep Scan AI)
- **Taint Source:** ${escapeInlineMarkdown(f.deepScanResult.taintSource)}
- **Taint Sink:** ${escapeInlineMarkdown(f.deepScanResult.taintSink)}
- **Verdict:** **${escapeInlineMarkdown(f.deepScanResult.verdict)}**
- **Bukti Lintas File:** ${escapeBlockMarkdown(f.deepScanResult.crossFileProof)}\n`
    : ''
}
---`
    )
    .join('\n\n');

  return `# LAPORAN AUDIT KEAMANAN KODE SUMBER (HYBRID AI-SAST)
## NusaShield AI-SAST — Source Code Security Auditor

- **Nama Proyek / Arsip:** ${escapeInlineMarkdown(projectName)}
- **Tanggal Audit:** ${new Date().toLocaleString('id-ID')}
- **Mode Profil Audit:** ${targetAudienceLabel}
- **Auditor Pelaksana:** ${escapeInlineMarkdown(auditorName)} (${escapeInlineMarkdown(organization)})
- **Skor Keamanan Akhir (Security Score):** **${securityScore} / 100**

---

## 1. Ringkasan Eksekutif
${escapeBlockMarkdown(executiveSummary)}

> **Konteks Kepatuhan:** ${complianceNote}

---

## 2. Tabel Matriks Risiko Keamanan

| Tingkat Keparahan (Severity) | Jumlah Celah Terverifikasi | Prioritas Penanganan SLA |
| :--- | :---: | :--- |
| **Critical (Kritis)** | ${counts.Critical} | Maksimal 1x24 Jam (Wajib Patch Sebelum Rilis Produksi) |
| **High (Tinggi)** | ${counts.High} | Maksimal 3x24 Jam |
| **Medium (Sedang)** | ${counts.Medium} | Maksimal 7 Hari Kerja |
| **Low (Rendah)** | ${counts.Low} | Siklus Pemeliharaan Berikutnya |
| **Total Temuan Valid** | **${verifiedFindings.length}** | - |

---

## 3. Detail Teknis per Celah & Kode Perbaikan

${findingDetails || '_Tidak ada celah keamanan aktif yang terverifikasi._'}

---
*Laporan ini dihasilkan secara otomatis oleh NusaShield AI-SAST (In-Memory Sandbox & Hybrid AI Security Auditor).*
`;
}

export function generateJsonReport(params: {
  projectName: string;
  profileMode: AuditProfileMode;
  securityScore: number;
  executiveSummary: string;
  findings: AuditFinding[];
  auditorName: string;
  organization: string;
}): string {
  const verifiedFindings = params.findings.filter(
    (f) => !f.isFalsePositive && f.verificationStatus !== 'ignored'
  );

  const payload = {
    schemaVersion: '2.0.0-nusashield-cicd',
    generatedAt: new Date().toISOString(),
    scanner: 'NusaShield AI-SAST Hybrid Engine (Semgrep + Gitleaks + OSV.dev + Gemini Triage)',
    project: {
      name: params.projectName,
      profileMode: params.profileMode,
      auditor: params.auditorName,
      organization: params.organization,
    },
    metrics: {
      securityScore: params.securityScore,
      ciGatePassed: params.securityScore >= 75 && verifiedFindings.every((f) => f.severity !== 'Critical'),
      totalVerifiedFindings: verifiedFindings.length,
      ignoredFalsePositives: params.findings.length - verifiedFindings.length,
      bySeverity: {
        critical: verifiedFindings.filter((f) => f.severity === 'Critical').length,
        high: verifiedFindings.filter((f) => f.severity === 'High').length,
        medium: verifiedFindings.filter((f) => f.severity === 'Medium').length,
        low: verifiedFindings.filter((f) => f.severity === 'Low').length,
      },
    },
    executiveSummary: params.executiveSummary,
    findings: verifiedFindings,
  };

  return JSON.stringify(payload, null, 2);
}

export function getInitialAuditHistory(): AuditHistoryRecord[] {
  return [
    {
      id: 'HIST-2025-001',
      projectName: 'portal-spbe-umkm-v1.0.zip',
      timestamp: '10 Nov 2026, 09:15',
      profileMode: 'egov',
      modelUsed: 'gemini-2.5-flash',
      securityScore: 28,
      totalFiles: 6,
      totalLines: 145,
      counts: {
        critical: 4,
        high: 3,
        medium: 2,
        low: 0,
        verified: 9,
        ignored: 0,
      },
      executiveSummary:
        'Audit awal menemukan kerentanan SQL Injection kritis pada modul login NIK warga serta kredensial database produksi yang belum dipindahkan ke Secret Manager.',
      findings: [],
    },
    {
      id: 'HIST-2025-002',
      projectName: 'portal-spbe-umkm-v1.1-patch1.zip',
      timestamp: '13 Nov 2026, 14:40',
      profileMode: 'egov',
      modelUsed: 'gemini-2.5-flash',
      securityScore: 62,
      totalFiles: 6,
      totalLines: 158,
      counts: {
        critical: 1,
        high: 2,
        medium: 2,
        low: 1,
        verified: 6,
        ignored: 1,
      },
      executiveSummary:
        'Setelah rotasi kredensial AWS/Database dan penerapan Prepared Statements pada sebagian modul, skor keamanan meningkat dari 28 menjadi 62.',
      findings: [],
    },
    {
      id: 'HIST-2025-003',
      projectName: 'kasir-digital-umkm-nusantara.zip',
      timestamp: '15 Nov 2026, 16:20',
      profileMode: 'umkm',
      modelUsed: 'gemini-2.5-pro',
      securityScore: 84,
      totalFiles: 8,
      totalLines: 210,
      counts: {
        critical: 0,
        high: 1,
        medium: 2,
        low: 0,
        verified: 3,
        ignored: 2,
      },
      executiveSummary:
        'Aplikasi kasir digital UMKM telah menerapkan sanitasi input dan autentikasi JWT yang kuat, menyisakan pembaruan minor pada paket dependensi npm.',
      findings: [],
    },
  ];
}

'use client';

import React, { useState } from 'react';
import Markdown from 'react-markdown';
import {
  CheckCircle2,
  XCircle,
  Sparkles,
  FileText,
  Download,
  Printer,
  FileJson,
  Send,
  Loader2,
  FolderSearch,
  Copy,
  Check,
  RotateCcw,
  GitBranch,
  Terminal,
  BrainCircuit,
  SlidersHorizontal,
} from 'lucide-react';
import {
  AIProviderConfig,
  AuditFinding,
  AuditProfileMode,
  CopilotMessage,
  DeepScanAnalysis,
  UserSession,
  VFSToolCallTrace,
  VirtualFile,
} from '@/lib/types';
import { calculateSecurityScore } from '@/lib/sast-engines';
import {
  generateJsonReport,
  generateMarkdownReport,
  sanitizeReportFilename,
} from '@/lib/report-generator';
import { parseApiJsonResponse } from '@/lib/utils';
import {
  getProviderDisplayName,
  getProviderShortBadge,
} from '@/lib/ai-providers-catalog';
import { useIsHydrated } from '@/lib/client-storage';
import AIProviderManagerPanel from './AIProviderManagerPanel';
import VulnerabilityTreemap from './VulnerabilityTreemap';

function safeMarkdownUrlTransform(rawUrl: string): string {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed) return '';
  if (trimmed.startsWith('#')) return trimmed;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.toString();
    }
    return '';
  } catch {
    return '';
  }
}

interface ResultsSplitWorkspaceViewProps {
  projectName: string;
  profileMode: AuditProfileMode;
  activeProvider: AIProviderConfig;
  customProviders: AIProviderConfig[];
  onSelectProvider: (config: AIProviderConfig) => void;
  onAddCustomProvider: (config: AIProviderConfig) => void;
  onRemoveCustomProvider: (id: string) => void;
  userSession: UserSession;
  files: VirtualFile[];
  findings: AuditFinding[];
  executiveSummary: string;
  onUpdateFinding: (updated: AuditFinding) => void;
  onAppendFindings: (newItems: AuditFinding[]) => void;
  onNewScan: () => void;
}

export default function ResultsSplitWorkspaceView({
  projectName,
  profileMode,
  activeProvider,
  customProviders,
  onSelectProvider,
  onAddCustomProvider,
  onRemoveCustomProvider,
  userSession,
  files,
  findings,
  executiveSummary,
  onUpdateFinding,
  onAppendFindings,
  onNewScan,
}: ResultsSplitWorkspaceViewProps) {
  const [selectedFindingId, setSelectedFindingId] = useState<string>(
    findings[0]?.id || ''
  );
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [categoryFilter, setCategoryFilter] = useState<string>('ALL');
  const [isDeepScanning, setIsDeepScanning] = useState<boolean>(false);
  const [deepScanError, setDeepScanError] = useState<string>('');
  const [isZeroDayHunting, setIsZeroDayHunting] = useState<boolean>(false);
  const [hunterBanner, setHunterBanner] = useState<string>('');
  const [copiedPatch, setCopiedPatch] = useState<boolean>(false);
  const [showReportModal, setShowReportModal] = useState<boolean>(false);
  const [showProviderModal, setShowProviderModal] = useState<boolean>(false);

  const isHydrated = useIsHydrated();

  // Copilot Chat State
  const [chatMessages, setChatMessages] = useState<CopilotMessage[]>([
    {
      id: 'MSG-WELCOME',
      role: 'assistant',
      timestamp: 'Sesi Aktif',
      content: `Halo **${userSession.name}**! Saya **NusaShield AI Security Copilot & Zero-Day Hunter**. Saya terhubung langsung ke Virtual File System (**${files.length} file** di memori proyek \`${projectName}\`) melalui 4 tool:\n- \`listFiles()\`\n- \`readFile(path)\`\n- \`searchCode(keyword)\`\n- \`analyzeBusinessLogic(targetPath)\` (Mendeteksi Race Condition TOCTOU, Negative Amount Bypass, Mass Assignment, & Prototype Pollution)\n\nSilakan klik salah satu tombol uji cepat di bawah atau tanyakan langsung.`,
    },
  ]);
  const [chatInput, setChatInput] = useState<string>('');
  const [isChatLoading, setIsChatLoading] = useState<boolean>(false);

  const securityScore = calculateSecurityScore(findings);

  const activeFindings = findings.filter(
    (f) => !f.isFalsePositive && f.verificationStatus !== 'ignored'
  );

  const counts = {
    Critical: activeFindings.filter((f) => f.severity === 'Critical').length,
    High: activeFindings.filter((f) => f.severity === 'High').length,
    Medium: activeFindings.filter((f) => f.severity === 'Medium').length,
    Low: activeFindings.filter((f) => f.severity === 'Low').length,
    LogicAndZeroDay: activeFindings.filter(
      (f) =>
        f.engine === 'LOGIC_ZERODAY_HEURISTIC' ||
        f.engine === 'AI_ZERO_DAY_HUNTER' ||
        f.category === 'BUSINESS_LOGIC' ||
        f.category === 'ZERO_DAY_HEURISTIC'
    ).length,
    Ignored: findings.filter(
      (f) => f.isFalsePositive || f.verificationStatus === 'ignored'
    ).length,
  };

  const filteredFindings = findings.filter((f) => {
    const isIgnored = f.isFalsePositive || f.verificationStatus === 'ignored';
    if (severityFilter === 'IGNORED') return isIgnored;
    if (severityFilter !== 'ALL' && (isIgnored || f.severity !== severityFilter)) {
      return false;
    }

    if (categoryFilter === 'LOGIC_ZERODAY') {
      return (
        f.engine === 'LOGIC_ZERODAY_HEURISTIC' ||
        f.engine === 'AI_ZERO_DAY_HUNTER' ||
        f.category === 'BUSINESS_LOGIC' ||
        f.category === 'ZERO_DAY_HEURISTIC'
      );
    }
    if (categoryFilter === 'OWASP_SAST') {
      return f.engine === 'SAST_PATTERN';
    }
    if (categoryFilter === 'SECRET') {
      return f.engine === 'SECRET_SCAN';
    }
    if (categoryFilter === 'DEPENDENCY') {
      return f.engine === 'DEPENDENCY_OSV';
    }

    return true;
  });

  const selectedFinding =
    findings.find((f) => f.id === selectedFindingId) ||
    filteredFindings[0] ||
    findings[0];

  const handleToggleVerification = (finding: AuditFinding, status: 'verified' | 'ignored') => {
    onUpdateFinding({
      ...finding,
      verificationStatus: status,
      isFalsePositive: status === 'ignored',
    });
  };

  const handleRunDeepScan = async () => {
    if (!selectedFinding) return;
    setIsDeepScanning(true);
    setDeepScanError('');

    try {
      const response = await fetch('/api/sast/deepscan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          finding: selectedFinding,
          files,
          model: activeProvider.modelId,
          providerConfig: activeProvider,
        }),
      });
      const data = await parseApiJsonResponse<{
        deepScanResult?: DeepScanAnalysis;
        error?: string;
      }>(response, 'Gagal menjalankan Deep Scan AI.');
      if (data.error || !data.deepScanResult) {
        throw new Error(data.error || 'Gagal menjalankan Deep Scan AI.');
      }

      const deepScanResult: DeepScanAnalysis = data.deepScanResult;
      onUpdateFinding({
        ...selectedFinding,
        deepScanResult,
      });
    } catch (err: unknown) {
      setDeepScanError(
        err instanceof Error ? err.message : 'Gagal menjalankan analisis mendalam.'
      );
    } finally {
      setIsDeepScanning(false);
    }
  };

  const handleRunZeroDayHunter = async () => {
    if (isZeroDayHunting) return;
    setIsZeroDayHunting(true);
    setHunterBanner('');

    try {
      const response = await fetch('/api/sast/zeroday-hunt', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          files,
          existingFindings: findings,
          model: activeProvider.modelId,
          providerConfig: activeProvider,
        }),
      });
      const data = await parseApiJsonResponse<{
        newFindings?: AuditFinding[];
        hunterSummary?: string;
        error?: string;
      }>(response, 'Gagal menjalankan AI Zero-Day Hunter.');
      if (data.error) {
        throw new Error(data.error || 'Gagal menjalankan AI Zero-Day Hunter.');
      }

      const newItems: AuditFinding[] = Array.isArray(data.newFindings) ? data.newFindings : [];
      if (newItems.length > 0) {
        onAppendFindings(newItems);
        setSelectedFindingId(newItems[0].id);
        setCategoryFilter('LOGIC_ZERODAY');
      }
      setHunterBanner(
        data.hunterSummary ||
          `AI Zero-Day & Logic Hunter selesai: ${newItems.length} temuan baru ditambahkan ke daftar.`
      );
    } catch (err: unknown) {
      setHunterBanner(
        err instanceof Error
          ? `Catatan AI Hunter: ${err.message}`
          : 'Gagal menjalankan AI Zero-Day Hunter.'
      );
    } finally {
      setIsZeroDayHunting(false);
    }
  };

  const handleSendChat = async (customPrompt?: string) => {
    const promptToSend = (customPrompt ?? chatInput).trim();
    if (!promptToSend || isChatLoading) return;

    const userMsg: CopilotMessage = {
      id: `MSG-${Date.now()}`,
      role: 'user',
      content: promptToSend,
      timestamp: new Date().toLocaleTimeString('id-ID', { hour: '2-digit', minute: '2-digit' }),
    };

    setChatMessages((prev) => [...prev, userMsg]);
    if (!customPrompt) setChatInput('');
    setIsChatLoading(true);

    try {
      const response = await fetch('/api/sast/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message: promptToSend,
          files,
          findings,
          activeFinding: selectedFinding,
          model: activeProvider.modelId,
          providerConfig: activeProvider,
        }),
      });

      const data = await parseApiJsonResponse<{
        reply?: string;
        toolCalls?: VFSToolCallTrace[];
        error?: string;
      }>(response, 'Gagal memproses pesan Copilot.');
      if (data.error) {
        throw new Error(data.error || 'Gagal memproses pesan Copilot.');
      }

      const botMsg: CopilotMessage = {
        id: `MSG-BOT-${Date.now()}`,
        role: 'assistant',
        content:
          data.reply ||
          'Analisis VFS selesai dilakukan. Silakan lihat bukti pemanggilan fungsi di atas.',
        timestamp: new Date().toLocaleTimeString('id-ID', { hour: '2-digit', minute: '2-digit' }),
        toolCalls: data.toolCalls,
      };
      setChatMessages((prev) => [...prev, botMsg]);
    } catch (err: unknown) {
      const errText =
        err instanceof Error ? err.message : 'Terjadi kendala saat menghubungi AI Copilot.';
      setChatMessages((prev) => [
        ...prev,
        {
          id: `MSG-ERR-${Date.now()}`,
          role: 'assistant',
          content: `**Peringatan Sistem:** ${errText}`,
          timestamp: new Date().toLocaleTimeString('id-ID', { hour: '2-digit', minute: '2-digit' }),
        },
      ]);
    } finally {
      setIsChatLoading(false);
    }
  };

  const handleCopyPatch = async () => {
    if (!selectedFinding) return;
    try {
      await navigator.clipboard?.writeText(selectedFinding.securePatch);
      setCopiedPatch(true);
      setTimeout(() => setCopiedPatch(false), 2000);
    } catch {
      // Clipboard API tidak tersedia atau ditolak browser
    }
  };

  const handleDownloadMarkdown = () => {
    const md = generateMarkdownReport({
      projectName,
      profileMode,
      securityScore,
      executiveSummary,
      findings,
      auditorName: userSession.name,
      organization: userSession.organization,
    });
    const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `Laporan-Audit-${sanitizeReportFilename(projectName)}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleDownloadJson = () => {
    const json = generateJsonReport({
      projectName,
      profileMode,
      securityScore,
      executiveSummary,
      findings,
      auditorName: userSession.name,
      organization: userSession.organization,
    });
    const blob = new Blob([json], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `nusashield-sast-${sanitizeReportFilename(projectName)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handlePrintPdf = () => {
    window.print();
  };

  return (
    <div className="max-w-[1440px] w-full min-w-0 mx-auto px-4 sm:px-6 lg:px-10 py-6 space-y-6 overflow-x-hidden">
      {/* Top Action & Summary Strip (Hidden on Print) */}
      <div className="no-print bg-[#0B1528] border border-slate-800 rounded-2xl p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-5 min-w-0 overflow-hidden">
        <div className="flex flex-wrap items-center gap-6 min-w-0">
          {/* Security Score Gauge */}
          <div className="flex items-center gap-4 pr-6 border-r border-slate-800 min-w-0 max-w-full">
            <div
              className={`w-16 h-16 shrink-0 rounded-2xl flex flex-col items-center justify-center font-mono font-bold border ${
                securityScore >= 75
                  ? 'bg-emerald-950/60 border-[#10B981] text-[#10B981]'
                  : securityScore >= 50
                  ? 'bg-amber-950/60 border-amber-400 text-amber-400'
                  : 'bg-rose-950/60 border-rose-500 text-rose-400'
              }`}
            >
              <span className="text-2xl tabular-nums">{securityScore}</span>
              <span className="text-[10px] text-slate-400">/100</span>
            </div>
            <div className="min-w-0">
              <div className="text-xs font-mono text-[#00F0FF]">SECURITY SCORE</div>
              <div className="text-base font-bold text-white break-words">{projectName}</div>
              <div className="text-xs text-slate-400">
                Profil:{' '}
                {profileMode === 'egov'
                  ? 'Layanan Publik / SPBE (SDG 16)'
                  : 'UMKM Digital (SDG 8)'}
              </div>
            </div>
          </div>

          {/* Severity & Logic/Zero-Day Distribution Counters */}
          <div className="grid grid-cols-3 sm:grid-cols-6 gap-4 font-mono tabular-nums">
            <div>
              <div className="text-xs text-rose-400">Critical</div>
              <div className="text-xl font-bold text-white">{counts.Critical}</div>
            </div>
            <div>
              <div className="text-xs text-orange-400">High</div>
              <div className="text-xl font-bold text-white">{counts.High}</div>
            </div>
            <div>
              <div className="text-xs text-amber-300">Medium</div>
              <div className="text-xl font-bold text-white">{counts.Medium}</div>
            </div>
            <div>
              <div className="text-xs text-sky-400">Low</div>
              <div className="text-xl font-bold text-white">{counts.Low}</div>
            </div>
            <div>
              <div className="text-xs text-[#00F0FF]">Logic &amp; 0-Day</div>
              <div className="text-xl font-bold text-[#00F0FF]">{counts.LogicAndZeroDay}</div>
            </div>
            <div>
              <div className="text-xs text-slate-400">Diabaikan (FP)</div>
              <div className="text-xl font-bold text-slate-400">{counts.Ignored}</div>
            </div>
          </div>
        </div>

        {/* Stage 5 & Stage 6 Primary Actions */}
        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={() => setShowProviderModal(true)}
            className="px-3.5 py-2.5 text-xs font-semibold text-slate-200 hover:text-[#00F0FF] bg-[#060D1A] border border-slate-700 hover:border-[#00F0FF]/60 rounded-lg transition-colors flex items-center gap-2 cursor-pointer whitespace-nowrap shrink-0"
          >
            <SlidersHorizontal className="w-3.5 h-3.5 text-[#00F0FF]" />
            <span>Ganti Model AI ({getProviderShortBadge(activeProvider)})</span>
          </button>

          <button
            type="button"
            onClick={handleRunZeroDayHunter}
            disabled={isZeroDayHunting}
            className="px-3.5 py-2.5 text-xs font-bold text-[#00F0FF] bg-[#0E1E38] hover:bg-[#152C52] border border-[#00F0FF]/60 rounded-lg transition-colors flex items-center gap-2 cursor-pointer whitespace-nowrap shrink-0 disabled:opacity-50"
          >
            {isZeroDayHunting ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" />
                <span>Memburu Zero-Day &amp; Logic Flaws...</span>
              </>
            ) : (
              <>
                <BrainCircuit className="w-4 h-4" />
                <span>AI Zero-Day &amp; Logic Hunter</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={onNewScan}
            className="px-3.5 py-2.5 text-xs font-semibold text-slate-300 hover:text-white bg-[#060D1A] border border-slate-700 rounded-lg transition-colors flex items-center gap-2 cursor-pointer whitespace-nowrap shrink-0"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Pindai ZIP Lain</span>
          </button>

          <button
            type="button"
            onClick={() => setShowReportModal(true)}
            className="px-4 py-2.5 text-xs font-bold text-[#060D1A] bg-[#00F0FF] hover:bg-[#00F0FF]/90 rounded-lg transition-colors flex items-center gap-2 cursor-pointer whitespace-nowrap shrink-0"
          >
            <FileText className="w-4 h-4" />
            <span>Buat Laporan Audit</span>
          </button>
        </div>
      </div>

      {hunterBanner && (
        <div className="no-print p-3.5 rounded-xl bg-[#0E1E38] border border-[#00F0FF] text-xs text-slate-100 flex items-center justify-between gap-4 min-w-0 overflow-hidden">
          <div className="flex items-center gap-2 min-w-0 flex-1">
            <BrainCircuit className="w-4 h-4 text-[#00F0FF] shrink-0" />
            <span className="min-w-0 whitespace-pre-line break-words">{hunterBanner}</span>
          </div>
          <button
            type="button"
            onClick={() => setHunterBanner('')}
            className="text-xs font-mono text-slate-400 hover:text-white cursor-pointer shrink-0"
          >
            [Tutup]
          </button>
        </div>
      )}

      {/* Executive Summary Bar (Hidden on Print) */}
      <div className="no-print bg-[#091324] border border-slate-800/90 rounded-xl p-4 text-xs text-slate-300 leading-relaxed min-w-0 overflow-hidden whitespace-pre-line break-words">
        <span className="font-bold text-[#00F0FF] mr-2">
          Ringkasan Eksekutif AI ({profileMode === 'egov' ? 'Konteks Kepala Instansi SPBE' : 'Konteks Pemilik UMKM Digital'}):
        </span>
        {executiveSummary}
      </div>

      {/* Interactive Recharts Security Treemap Visualization */}
      <VulnerabilityTreemap
        findings={findings}
        selectedFindingId={selectedFinding?.id || ''}
        onSelectFinding={(id) => {
          setSelectedFindingId(id);
          setDeepScanError('');
          setSeverityFilter('ALL');
          setCategoryFilter('ALL');
        }}
      />

      {/* STAGE 4: SPLIT-SCREEN WORKSPACE (Left: Findings & Code Diff, Right: AI Security Copilot) */}
      <div className="no-print grid grid-cols-1 lg:grid-cols-12 gap-6 items-start min-w-0">
        {/* LEFT PANEL (7 Cols): Vulnerability List & Code Diff Viewer */}
        <div className="lg:col-span-7 min-w-0 overflow-hidden space-y-5">
          {/* Interactive Filter Controls */}
          <div className="bg-[#0B1528] border border-slate-800 rounded-2xl p-4 space-y-3.5 min-w-0 overflow-hidden">
            {/* Category Filter Row */}
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
              <span className="text-xs font-bold text-white">
                Filter Kategori Mesin Deteksi:
              </span>
              <div className="flex flex-wrap items-center gap-1 p-1 bg-[#060D1A] rounded-lg border border-slate-800">
                {[
                  { key: 'ALL', label: `Semua (${findings.length})` },
                  {
                    key: 'LOGIC_ZERODAY',
                    label: `Zero-Day & Logic Flaws (${counts.LogicAndZeroDay})`,
                  },
                  { key: 'OWASP_SAST', label: 'OWASP SAST' },
                  { key: 'SECRET', label: 'Secret' },
                  { key: 'DEPENDENCY', label: 'Dependency CVE' },
                ].map((cat) => (
                  <button
                    key={cat.key}
                    type="button"
                    onClick={() => setCategoryFilter(cat.key)}
                    className={`px-2.5 py-1 text-[11px] font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                      categoryFilter === cat.key
                        ? 'bg-[#112240] text-[#00F0FF]'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {cat.label}
                  </button>
                ))}
              </div>
            </div>

            {/* Severity Filter Row */}
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs text-slate-400 font-mono">
                Menampilkan {filteredFindings.length} temuan sesuai filter
              </span>

              <div className="flex flex-wrap items-center gap-1 p-1 bg-[#060D1A] rounded-lg border border-slate-800">
                {[
                  { key: 'ALL', label: 'Semua Keparahan' },
                  { key: 'Critical', label: `Critical (${counts.Critical})` },
                  { key: 'High', label: `High (${counts.High})` },
                  { key: 'Medium', label: `Medium (${counts.Medium})` },
                  { key: 'IGNORED', label: `Diabaikan (${counts.Ignored})` },
                ].map((tab) => (
                  <button
                    key={tab.key}
                    type="button"
                    onClick={() => setSeverityFilter(tab.key)}
                    className={`px-2.5 py-1 text-[11px] font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                      severityFilter === tab.key
                        ? 'bg-[#112240] text-[#10B981]'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>
            </div>

            {/* Findings List */}
            <div className="space-y-2 max-h-[280px] overflow-y-auto pr-1">
              {filteredFindings.map((item) => {
                const isSelected = selectedFinding?.id === item.id;
                const isIgnored =
                  item.isFalsePositive || item.verificationStatus === 'ignored';
                const sevColor =
                  item.severity === 'Critical'
                    ? 'text-rose-400'
                    : item.severity === 'High'
                    ? 'text-orange-400'
                    : item.severity === 'Medium'
                    ? 'text-amber-300'
                    : 'text-sky-400';

                const engineLabel =
                  item.engine === 'AI_ZERO_DAY_HUNTER'
                    ? 'AI Zero-Day Hunter'
                    : item.engine === 'LOGIC_ZERODAY_HEURISTIC'
                    ? item.category === 'ZERO_DAY_HEURISTIC'
                      ? 'Zero-Day Heuristic'
                      : 'Business Logic Flaw'
                    : item.engine === 'SECRET_SCAN'
                    ? 'Secret Scanner'
                    : item.engine === 'DEPENDENCY_OSV'
                    ? 'OSV Dependency'
                    : 'Pattern SAST';

                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setSelectedFindingId(item.id);
                      setDeepScanError('');
                    }}
                    className={`w-full text-left p-3.5 rounded-xl border transition-all cursor-pointer flex items-start justify-between gap-3 ${
                      isSelected
                        ? 'bg-[#0F213E] border-[#00F0FF]'
                        : 'bg-[#060D1A]/90 border-slate-800/90 hover:border-slate-700'
                    } ${isIgnored ? 'opacity-60' : ''}`}
                  >
                    <div className="space-y-1 min-w-0">
                      <div className="text-xs font-mono flex items-center gap-2 text-slate-400">
                        <span className={`font-bold ${sevColor}`}>{item.severity}</span>
                        <span>·</span>
                        <span className="text-[#00F0FF]">{engineLabel}</span>
                        <span>·</span>
                        <span>{item.cwe}</span>
                        <span>·</span>
                        <span className="truncate text-slate-300">
                          {item.filePath}:{item.lineStart}
                        </span>
                      </div>
                      <div className="text-sm font-semibold text-white truncate">
                        {item.title}
                      </div>
                    </div>

                    <div className="text-right font-mono text-[11px] shrink-0">
                      <div className="text-slate-400">{item.id}</div>
                      <div className={isIgnored ? 'text-slate-500' : 'text-[#10B981]'}>
                        {isIgnored ? 'False Positive' : 'Terverifikasi'}
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Code Diff Viewer & Deep Scan Inspector */}
          {selectedFinding && (
            <div className="bg-[#0B1528] border border-slate-800 rounded-2xl p-6 space-y-5 min-w-0 overflow-hidden">
              {/* Finding Header + Verification Actions */}
              <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4 border-b border-slate-800 pb-4 min-w-0">
                <div className="space-y-1 min-w-0 flex-1">
                  <div className="text-xs font-mono text-slate-400 flex flex-wrap items-center gap-x-2 gap-y-1">
                    <span>{selectedFinding.id}</span>
                    <span>·</span>
                    <span className="text-[#00F0FF]">{selectedFinding.engine}</span>
                    <span>·</span>
                    <span className="text-[#10B981]">{selectedFinding.cwe}</span>
                    <span>·</span>
                    <span>{selectedFinding.owasp}</span>
                    <span>·</span>
                    <span className="tabular-nums">
                      CVSS {selectedFinding.cvssScore.toFixed(1)}
                    </span>
                  </div>
                  <h3 className="text-lg font-bold text-white break-words">
                    {selectedFinding.title}
                  </h3>
                  <p className="text-xs font-mono text-slate-300 break-words">
                    Lokasi File:{' '}
                    <span className="text-[#00F0FF] break-all">{selectedFinding.filePath}</span> (Baris{' '}
                    {selectedFinding.lineStart}–{selectedFinding.lineEnd})
                  </p>
                </div>

                {/* Verification Toggle Buttons */}
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => handleToggleVerification(selectedFinding, 'verified')}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold border transition-colors flex items-center gap-1.5 cursor-pointer whitespace-nowrap ${
                      !selectedFinding.isFalsePositive &&
                      selectedFinding.verificationStatus !== 'ignored'
                        ? 'bg-emerald-950/70 border-[#10B981] text-[#10B981]'
                        : 'bg-[#060D1A] border-slate-700 text-slate-400 hover:text-white'
                    }`}
                  >
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    <span>Tandai Terverifikasi</span>
                  </button>

                  <button
                    type="button"
                    onClick={() => handleToggleVerification(selectedFinding, 'ignored')}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold border transition-colors flex items-center gap-1.5 cursor-pointer whitespace-nowrap ${
                      selectedFinding.isFalsePositive ||
                      selectedFinding.verificationStatus === 'ignored'
                        ? 'bg-rose-950/70 border-rose-500 text-rose-300'
                        : 'bg-[#060D1A] border-slate-700 text-slate-400 hover:text-white'
                    }`}
                  >
                    <XCircle className="w-3.5 h-3.5" />
                    <span>Abaikan (False Positive)</span>
                  </button>
                </div>
              </div>

              {/* Vulnerable Code (Red Highlight) vs Secure Patch (Green Highlight) */}
              <div className="space-y-4 min-w-0">
                <div className="rounded-xl overflow-hidden border border-rose-900/70 bg-rose-950/20 min-w-0 max-w-full">
                  <div className="px-4 py-2 bg-rose-950/60 border-b border-rose-900/60 flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-rose-300">
                    <span className="min-w-0 break-all">
                      - KODE RENTAN ({selectedFinding.filePath}:{selectedFinding.lineStart})
                    </span>
                    <span className="shrink-0">Dampak: {selectedFinding.severity}</span>
                  </div>
                  <pre className="p-4 text-xs font-mono text-rose-200 max-w-full overflow-x-auto whitespace-pre-wrap break-words leading-relaxed">
                    <code className="block max-w-full break-words">
                      {selectedFinding.vulnerableCode}
                    </code>
                  </pre>
                </div>

                <div className="rounded-xl overflow-hidden border border-emerald-900/70 bg-emerald-950/20 min-w-0 max-w-full">
                  <div className="px-4 py-2 bg-emerald-950/60 border-b border-emerald-900/60 flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-emerald-300">
                    <span className="min-w-0 break-words">
                      + REKOMENDASI KODE AMAN (SECURE PATCH AI)
                    </span>
                    <button
                      type="button"
                      onClick={handleCopyPatch}
                      className="flex items-center gap-1 text-emerald-300 hover:text-white cursor-pointer shrink-0"
                    >
                      {copiedPatch ? (
                        <>
                          <Check className="w-3.5 h-3.5" />
                          <span>Tersalin</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5" />
                          <span>Salin Patch</span>
                        </>
                      )}
                    </button>
                  </div>
                  <pre className="p-4 text-xs font-mono text-emerald-200 max-w-full overflow-x-auto whitespace-pre-wrap break-words leading-relaxed">
                    <code className="block max-w-full break-words">
                      {selectedFinding.securePatch}
                    </code>
                  </pre>
                </div>
              </div>

              {/* Technical Explanation & AI Triage Reasoning */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs min-w-0">
                <div className="p-4 rounded-xl bg-[#060D1A] border border-slate-800 space-y-1.5 min-w-0 overflow-hidden">
                  <div className="font-bold text-white">Dampak Eksploitasi &amp; Risiko Bisnis</div>
                  <p className="text-slate-300 leading-relaxed whitespace-pre-line break-words">
                    {selectedFinding.exploitationImpact}
                  </p>
                </div>
                <div className="p-4 rounded-xl bg-[#060D1A] border border-slate-800 space-y-1.5 min-w-0 overflow-hidden">
                  <div className="font-bold text-[#00F0FF]">Catatan Validasi AI &amp; Remediasi</div>
                  <p className="text-slate-300 leading-relaxed whitespace-pre-line break-words">
                    {selectedFinding.aiTriageReasoning}
                  </p>
                </div>
              </div>

              {/* On-Demand Deep Scan AI Button & Output */}
              <div className="pt-2 border-t border-slate-800 space-y-4 min-w-0">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 min-w-0">
                  <div className="min-w-0 flex-1">
                    <div className="text-xs font-bold text-white flex items-center gap-1.5">
                      <GitBranch className="w-4 h-4 text-[#00F0FF] shrink-0" />
                      <span>
                        Pelacakan Alur Data &amp; State Lintas File (Source-to-Sink Taint Analysis)
                      </span>
                    </div>
                    <p className="text-xs text-slate-400 whitespace-pre-line break-words">
                      Memeriksa seluruh file di memori ZIP apakah input atau state bisnis melewati
                      validasi/locking
                    </p>
                  </div>

                  <button
                    type="button"
                    onClick={handleRunDeepScan}
                    disabled={isDeepScanning}
                    className="px-4 py-2 bg-[#112240] hover:bg-[#193058] border border-[#00F0FF] text-[#00F0FF] text-xs font-bold rounded-lg transition-colors flex items-center gap-2 cursor-pointer whitespace-nowrap shrink-0 disabled:opacity-50"
                  >
                    {isDeepScanning ? (
                      <>
                        <Loader2 className="w-4 h-4 animate-spin" />
                        <span>Melacak Taint Lintas File...</span>
                      </>
                    ) : (
                      <>
                        <Sparkles className="w-4 h-4" />
                        <span>Analisis Lebih Dalam (Deep Scan AI)</span>
                      </>
                    )}
                  </button>
                </div>

                {deepScanError && (
                  <div className="p-3 rounded-lg bg-rose-950/50 border border-rose-800 text-xs text-rose-300 whitespace-pre-line break-words">
                    {deepScanError}
                  </div>
                )}

                {selectedFinding.deepScanResult && (
                  <div className="p-4 rounded-xl bg-[#060D1A] border border-[#00F0FF]/50 space-y-4 text-xs min-w-0 overflow-hidden">
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3 min-w-0">
                      <span className="font-mono font-bold text-[#00F0FF] break-words">
                        HASIL DEEP SCAN TAINT ANALYSIS ({selectedFinding.deepScanResult.analyzedAt})
                      </span>
                      <span className="font-mono font-bold text-rose-400 break-words">
                        Verdict: {selectedFinding.deepScanResult.verdict}
                      </span>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 font-mono min-w-0">
                      <div className="p-3 rounded-lg bg-[#0B1528] border border-slate-800 min-w-0 overflow-hidden">
                        <div className="text-slate-400 text-[11px]">TAINT SOURCE (SUMBER INPUT)</div>
                        <div className="text-white mt-0.5 whitespace-pre-line break-words">
                          {selectedFinding.deepScanResult.taintSource}
                        </div>
                      </div>
                      <div className="p-3 rounded-lg bg-[#0B1528] border border-slate-800 min-w-0 overflow-hidden">
                        <div className="text-slate-400 text-[11px]">
                          TAINT SINK (TITIK EKSEKUSI)
                        </div>
                        <div className="text-rose-300 mt-0.5 whitespace-pre-line break-words">
                          {selectedFinding.deepScanResult.taintSink}
                        </div>
                      </div>
                    </div>

                    <div className="space-y-2 min-w-0">
                      <div className="font-semibold text-slate-200">
                        Jejak Propagasi Alur Data Lintas File:
                      </div>
                      {selectedFinding.deepScanResult.propagationPath.map((step, i) => (
                        <div
                          key={i}
                          className="p-3 rounded-lg bg-[#0B1528] border border-slate-800/80 space-y-1 min-w-0 overflow-hidden"
                        >
                          <div className="flex items-center justify-between font-mono text-[11px] min-w-0">
                            <span className="text-[#00F0FF] break-all">
                              Langkah {i + 1}: {step.file} (Baris {step.line})
                            </span>
                          </div>
                          <p className="text-slate-300 whitespace-pre-line break-words">{step.step}</p>
                          <pre className="text-[11px] font-mono text-slate-400 bg-[#060D1A] p-2 rounded mt-1 max-w-full overflow-x-auto whitespace-pre-wrap break-words">
                            <code className="block max-w-full break-words">{step.snippet}</code>
                          </pre>
                        </div>
                      ))}
                    </div>

                    <div className="p-3 rounded-lg bg-[#0B1528] border border-slate-800 space-y-1 min-w-0 overflow-hidden">
                      <div className="font-bold text-[#10B981]">Bukti Analisis Lintas File:</div>
                      <p className="text-slate-300 leading-relaxed whitespace-pre-line break-words">
                        {selectedFinding.deepScanResult.crossFileProof}
                      </p>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>

        {/* RIGHT PANEL (5 Cols): AI Security Copilot Chat with VFS Tool Use */}
        <div className="lg:col-span-5 min-w-0 overflow-hidden bg-[#0B1528] border border-slate-800 rounded-2xl flex flex-col h-[810px] sticky top-20">
          {/* Copilot Header */}
          <div className="p-4 border-b border-slate-800 flex items-center justify-between gap-3 min-w-0">
            <div className="min-w-0 flex-1">
              <h3 className="text-sm font-bold text-white flex items-center gap-2 min-w-0">
                <FolderSearch className="w-4 h-4 text-[#00F0FF] shrink-0" />
                <span className="truncate">AI Security Copilot (Zero-Day &amp; Logic VFS Tools)</span>
              </h3>
              <p className="text-[11px] text-slate-400 font-mono mt-0.5 break-words">
                listFiles() · readFile(path) · searchCode(kw) · analyzeBusinessLogic(path)
              </p>
            </div>
            <span className="text-[11px] font-mono text-[#10B981] truncate max-w-[165px] shrink-0">
              {getProviderDisplayName(activeProvider)}
            </span>
          </div>

          {/* Quick Prompt Starters */}
          <div className="px-4 py-2.5 bg-[#081020] border-b border-slate-800 space-y-1.5 min-w-0">
            <div className="text-[11px] text-slate-400 font-medium">
              Uji Pemanggilan Fungsi VFS (Klik untuk bertanya):
            </div>
            <div className="flex flex-wrap gap-1.5 min-w-0">
              <button
                type="button"
                onClick={() =>
                  handleSendChat(
                    'Gunakan analyzeBusinessLogic untuk mengaudit celah Race Condition (TOCTOU), nominal negatif, dan Prototype Pollution di backend/pencairan_hibah.js'
                  )
                }
                className="text-left px-2.5 py-1.5 rounded-lg bg-[#0E1E38] hover:bg-[#162C50] border border-[#00F0FF]/50 text-[11px] text-[#00F0FF] transition-colors cursor-pointer break-words max-w-full"
              >
                &ldquo;Audit Business Logic &amp; Zero-Day di pencairan_hibah.js&rdquo;
              </button>
              <button
                type="button"
                onClick={() =>
                  handleSendChat(
                    'Coba cek apakah fungsi login di auth.js memanggil middleware sanitasi di file lain?'
                  )
                }
                className="text-left px-2.5 py-1.5 rounded-lg bg-[#060D1A] hover:bg-slate-900 border border-slate-700 text-[11px] text-slate-300 transition-colors cursor-pointer break-words max-w-full"
              >
                &ldquo;Cek apakah login di auth.js memanggil middleware sanitasi?&rdquo;
              </button>
            </div>
          </div>

          {/* Chat Messages History */}
          <div className="flex-1 min-w-0 p-4 space-y-4 overflow-y-auto overflow-x-hidden">
            {chatMessages.map((msg) => (
              <div
                key={msg.id}
                className={`flex flex-col min-w-0 w-full ${
                  msg.role === 'user' ? 'items-end' : 'items-start'
                }`}
              >
                <div
                  className={`max-w-[92%] min-w-0 overflow-hidden rounded-2xl p-3.5 text-xs space-y-2.5 ${
                    msg.role === 'user'
                      ? 'bg-[#00F0FF] text-[#060D1A] font-medium'
                      : 'bg-[#060D1A] border border-slate-800 text-slate-200'
                  }`}
                >
                  {/* Display VFS Function Call Traces if executed */}
                  {msg.toolCalls && msg.toolCalls.length > 0 && (
                    <div className="p-2.5 rounded-lg bg-[#0B1528] border border-[#00F0FF]/40 space-y-1.5 font-mono text-[11px] min-w-0 overflow-hidden">
                      <div className="text-[#00F0FF] font-bold flex items-center gap-1.5">
                        <Terminal className="w-3.5 h-3.5 shrink-0" />
                        <span>Eksekusi VFS Tool oleh AI:</span>
                      </div>
                      {msg.toolCalls.map((tc, i) => (
                        <div key={i} className="text-slate-300 whitespace-pre-line break-words min-w-0">
                          <span className="text-[#10B981]">{tc.toolName}</span>(
                          {Object.entries(tc.args)
                            .map(([k, v]) => `${k}="${v}"`)
                            .join(', ')}
                          ) → <span className="text-slate-400">{tc.resultSummary}</span>
                        </div>
                      ))}
                    </div>
                  )}

                  <div className="markdown-body min-w-0 max-w-full overflow-hidden leading-relaxed space-y-2 whitespace-pre-line break-words">
                    <Markdown
                      urlTransform={safeMarkdownUrlTransform}
                      components={{
                        p: ({ children, ...props }) => (
                          <p className="whitespace-pre-line break-words leading-relaxed" {...props}>
                            {children}
                          </p>
                        ),
                        ul: ({ children, ...props }) => (
                          <ul className="list-disc pl-4 space-y-1 min-w-0" {...props}>
                            {children}
                          </ul>
                        ),
                        ol: ({ children, ...props }) => (
                          <ol className="list-decimal pl-4 space-y-1 min-w-0" {...props}>
                            {children}
                          </ol>
                        ),
                        li: ({ children, ...props }) => (
                          <li className="whitespace-pre-line break-words" {...props}>
                            {children}
                          </li>
                        ),
                        blockquote: ({ children, ...props }) => (
                          <blockquote
                            className="border-l-2 border-[#00F0FF]/50 pl-3 text-slate-300 italic whitespace-pre-line break-words min-w-0"
                            {...props}
                          >
                            {children}
                          </blockquote>
                        ),
                        pre: ({ children, ...props }) => (
                          <pre
                            className="my-2 p-3 rounded-lg bg-[#0B1528] border border-slate-800 text-[11px] font-mono text-slate-200 max-w-full overflow-x-auto whitespace-pre-wrap break-words"
                            {...props}
                          >
                            {children}
                          </pre>
                        ),
                        code: ({ className, children, ...props }) => {
                          const isBlock = Boolean(className) || String(children).includes('\n');
                          if (isBlock) {
                            return (
                              <code
                                className={`font-mono text-[11px] block max-w-full overflow-x-auto whitespace-pre-wrap break-words ${className || ''}`}
                                {...props}
                              >
                                {children}
                              </code>
                            );
                          }
                          return (
                            <code
                              className="font-mono text-[11px] px-1 py-0.5 rounded bg-[#0B1528] text-[#00F0FF] max-w-full break-all"
                              {...props}
                            >
                              {children}
                            </code>
                          );
                        },
                        table: ({ children, ...props }) => (
                          <div className="max-w-full overflow-x-auto my-2 rounded-lg border border-slate-800">
                            <table className="w-full text-left border-collapse text-[11px]" {...props}>
                              {children}
                            </table>
                          </div>
                        ),
                        a: ({ href, children, ...props }) => {
                          const safeHref = safeMarkdownUrlTransform(href || '');
                          if (!safeHref) {
                            return <span className="text-slate-300">{children}</span>;
                          }
                          return (
                            <a
                              href={safeHref}
                              target="_blank"
                              rel="noopener noreferrer nofollow"
                              className="text-[#00F0FF] underline break-all"
                              {...props}
                            >
                              {children}
                            </a>
                          );
                        },
                        img: () => null,
                      }}
                    >
                      {msg.content}
                    </Markdown>
                  </div>
                </div>
                <span className="text-[10px] font-mono text-slate-500 mt-1 px-1">
                  {msg.role === 'user' ? 'Anda' : 'NusaShield Copilot'} · {msg.timestamp}
                </span>
              </div>
            ))}

            {isChatLoading && (
              <div className="flex items-center gap-2 text-xs font-mono text-[#00F0FF] p-3 rounded-xl bg-[#060D1A] border border-slate-800 min-w-0">
                <Loader2 className="w-4 h-4 animate-spin shrink-0" />
                <span className="min-w-0 break-words">
                  AI sedang menjalankan VFS Tools &amp; menganalisis logika kode...
                </span>
              </div>
            )}
          </div>

          {/* Chat Input Form */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              handleSendChat();
            }}
            className="p-3.5 border-t border-slate-800 bg-[#081020] flex items-center gap-2 min-w-0"
          >
            <input
              type="text"
              value={chatInput}
              onChange={(e) => setChatInput(e.target.value)}
              placeholder="Tanyakan celah Business Logic, Zero-Day, atau hubungan antar file..."
              className="flex-1 min-w-0 px-3.5 py-2.5 text-xs bg-[#060D1A] border border-slate-700 rounded-xl text-white focus:outline-none focus:border-[#00F0FF]"
            />
            <button
              type="submit"
              disabled={isChatLoading || !chatInput.trim()}
              className="p-2.5 bg-[#00F0FF] hover:bg-[#00F0FF]/90 text-[#060D1A] rounded-xl transition-colors cursor-pointer disabled:opacity-50 shrink-0"
            >
              <Send className="w-4 h-4" />
            </button>
          </form>
        </div>
      </div>

      {/* ON-DEMAND AI PROVIDER SWITCHER MODAL (Hidden on Print) */}
      {showProviderModal && (
        <div className="no-print fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4 overflow-y-auto">
          <div className="max-w-2xl w-full my-8">
            <AIProviderManagerPanel
              activeProvider={activeProvider}
              customProviders={customProviders}
              onSelectProvider={onSelectProvider}
              onAddCustomProvider={onAddCustomProvider}
              onRemoveCustomProvider={onRemoveCustomProvider}
              compactMode
              onCloseModal={() => setShowProviderModal(false)}
            />
          </div>
        </div>
      )}

      {/* STAGE 5: REPORT GENERATOR MODAL (Hidden on Print) */}
      {showReportModal && (
        <div className="no-print fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-[#0B1528] border border-slate-700 rounded-2xl max-w-2xl w-full p-6 sm:p-8 space-y-6">
            <div className="flex items-center justify-between border-b border-slate-800 pb-4">
              <div>
                <h3 className="text-lg font-bold text-white">
                  Generator Laporan Audit Keamanan Resmi
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Mengekspor {activeFindings.length} celah keamanan terverifikasi (termasuk{' '}
                  {counts.LogicAndZeroDay} temuan Business Logic &amp; Zero-Day)
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowReportModal(false)}
                className="text-xs font-mono text-slate-400 hover:text-white cursor-pointer"
              >
                [Tutup]
              </button>
            </div>

            <div className="p-4 rounded-xl bg-[#060D1A] border border-slate-800 space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Proyek Audit:</span>
                <span className="font-mono font-bold text-white">{projectName}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Sasaran Laporan Eksekutif:</span>
                <span className="text-[#00F0FF] font-semibold">
                  {profileMode === 'egov'
                    ? 'Kepala Instansi Layanan Publik / SPBE (SDG 16)'
                    : 'Pemilik UMKM / CTO Startup Digital (SDG 8)'}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Skor Keamanan Akhir:</span>
                <span className="font-mono font-bold text-[#10B981]">{securityScore} / 100</span>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
              <button
                type="button"
                onClick={handleDownloadMarkdown}
                className="p-4 rounded-xl bg-[#060D1A] hover:bg-[#0E1E38] border border-slate-700 hover:border-[#00F0FF] text-left space-y-2 transition-all cursor-pointer"
              >
                <Download className="w-6 h-6 text-[#00F0FF]" />
                <div className="text-sm font-bold text-white">Download Markdown (.md)</div>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Ringkasan Eksekutif, Matriks Risiko, Analisis Logic Flaws, &amp; Kode Patch.
                </p>
              </button>

              <button
                type="button"
                onClick={handlePrintPdf}
                className="p-4 rounded-xl bg-[#060D1A] hover:bg-[#0E1E38] border border-slate-700 hover:border-[#10B981] text-left space-y-2 transition-all cursor-pointer"
              >
                <Printer className="w-6 h-6 text-[#10B981]" />
                <div className="text-sm font-bold text-white">Export / Cetak PDF (.pdf)</div>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Format Print-Ready Audit Report resmi dengan kop laporan siap simpan ke PDF.
                </p>
              </button>

              <button
                type="button"
                onClick={handleDownloadJson}
                className="p-4 rounded-xl bg-[#060D1A] hover:bg-[#0E1E38] border border-slate-700 hover:border-amber-400 text-left space-y-2 transition-all cursor-pointer"
              >
                <FileJson className="w-6 h-6 text-amber-400" />
                <div className="text-sm font-bold text-white">Download JSON (.json)</div>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Data terstruktur untuk integrasi pipeline CI/CD GitHub Actions / GitLab CI.
                </p>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* PRINT-READY OFFICIAL AUDIT REPORT (Visible when printing to PDF via window.print()) */}
      <div className="hidden print-only text-slate-900 bg-white p-6 space-y-6">
        <div className="border-b-2 border-slate-900 pb-4 flex items-start justify-between">
          <div>
            <h1 className="text-2xl font-bold uppercase tracking-tight">
              LAPORAN AUDIT KEAMANAN KODE SUMBER (HYBRID AI-SAST &amp; ZERO-DAY AUDITOR)
            </h1>
            <p className="text-sm text-slate-600">
              NusaShield AI-SAST — Source Code Security Auditor (
              {profileMode === 'egov'
                ? 'Smart Governance / SPBE - SDG 16'
                : 'Digital Empowerment / UMKM - SDG 8'}
              )
            </p>
          </div>
          <div className="text-right font-mono text-xs">
            <div className="font-bold text-lg">SKOR: {securityScore} / 100</div>
            <div>Tanggal: {isHydrated ? new Date().toLocaleDateString('id-ID') : '-'}</div>
          </div>
        </div>

        <div className="grid grid-cols-2 gap-4 text-xs border border-slate-300 rounded p-4">
          <div>
            <strong>Proyek / Arsip:</strong> {projectName}
          </div>
          <div>
            <strong>Auditor Pelaksana:</strong> {userSession.name}
          </div>
          <div>
            <strong>Instansi / Unit:</strong> {userSession.organization}
          </div>
          <div>
            <strong>Total Celah Terverifikasi:</strong> {activeFindings.length} Temuan Valid (
            {counts.LogicAndZeroDay} Business Logic &amp; Zero-Day)
          </div>
        </div>

        <div className="space-y-2">
          <h2 className="text-base font-bold uppercase border-b border-slate-300 pb-1">
            1. Ringkasan Eksekutif
          </h2>
          <p className="text-xs leading-relaxed text-slate-800">{executiveSummary}</p>
        </div>

        <div className="space-y-3">
          <h2 className="text-base font-bold uppercase border-b border-slate-300 pb-1">
            2. Daftar Detail Celah Keamanan &amp; Rekomendasi Perbaikan
          </h2>
          {activeFindings.map((f, idx) => (
            <div
              key={f.id}
              className="border border-slate-300 rounded p-4 space-y-2 print-break-inside-avoid text-xs"
            >
              <div className="flex items-center justify-between font-bold">
                <span>
                  {idx + 1}. [{f.severity.toUpperCase()}] {f.title} ({f.cwe} · {f.owasp})
                </span>
                <span className="font-mono">
                  {f.filePath}:{f.lineStart}
                </span>
              </div>
              <p className="whitespace-pre-line break-words">
                <strong>Dampak Eksploitasi:</strong> {f.exploitationImpact}
              </p>
              <div className="min-w-0">
                <strong>Kode Rentan:</strong>
                <pre className="bg-slate-100 p-2 rounded font-mono text-[10px] max-w-full overflow-x-auto whitespace-pre-wrap break-words mt-1">
                  <code className="block max-w-full break-words">{f.vulnerableCode}</code>
                </pre>
              </div>
              <div className="min-w-0">
                <strong>Rekomendasi Kode Aman (Secure Patch):</strong>
                <pre className="bg-slate-100 p-2 rounded font-mono text-[10px] max-w-full overflow-x-auto whitespace-pre-wrap break-words mt-1">
                  <code className="block max-w-full break-words">{f.securePatch}</code>
                </pre>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

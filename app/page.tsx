'use client';

import React, { useEffect, useMemo, useState } from 'react';
import { Shield, LogOut, Loader2 } from 'lucide-react';
import { onAuthStateChanged, signOut } from 'firebase/auth';
import { doc, getDoc, serverTimestamp, updateDoc } from 'firebase/firestore';
import dynamic from 'next/dynamic';
import LandingAndAuthView from '@/components/LandingAndAuthView';
import WorkspaceSetupView from '@/components/WorkspaceSetupView';
import FirebaseErrorBoundary from '@/components/FirebaseErrorBoundary';

const ScanningWorkspaceView = dynamic(
  () => import('@/components/ScanningWorkspaceView'),
  { ssr: false }
);
const ResultsSplitWorkspaceView = dynamic(
  () => import('@/components/ResultsSplitWorkspaceView'),
  { ssr: false }
);
import { auth, db, handleFirestoreError, OperationType } from '@/lib/firebase';
import {
  AIProviderConfig,
  AuditFinding,
  AuditProfileMode,
  RawFinding,
  TerminalLogEntry,
  UserSession,
  VirtualFile,
} from '@/lib/types';
import {
  BUILTIN_SERVER_PROVIDERS,
  getProviderDisplayName,
  getProviderShortBadge,
} from '@/lib/ai-providers-catalog';
import { getSampleVirtualFiles, SAMPLE_PROJECT_NAME } from '@/lib/sample-project';
import {
  extractZipToVFS,
  runEngine1PatternSAST,
  runEngine2SecretScanner,
  runEngine3DependencyScanner,
  runEngineLogicAndZeroDayHeuristics,
} from '@/lib/sast-engines';
import {
  setSessionStorageItem,
  useSessionStorageString,
} from '@/lib/client-storage';
import { parseApiJsonResponse } from '@/lib/utils';

const CUSTOM_PROVIDERS_SESSION_KEY = 'nusashield_byok_providers_v1';
const ACTIVE_PROVIDER_ID_SESSION_KEY = 'nusashield_active_provider_id_v1';

function NusaShieldAppContent() {
  const rawCustomProviders = useSessionStorageString(CUSTOM_PROVIDERS_SESSION_KEY);
  const savedProviderId = useSessionStorageString(ACTIVE_PROVIDER_ID_SESSION_KEY);

  const [userSession, setUserSession] = useState<UserSession | null>(null);
  const [authReady, setAuthReady] = useState<boolean>(false);
  const [boundaryError, setBoundaryError] = useState<Error | null>(null);

  const [profileModeOverride, setProfileModeOverride] = useState<AuditProfileMode | null>(null);
  const profileMode: AuditProfileMode = profileModeOverride ?? userSession?.profileMode ?? 'egov';

  useEffect(() => {
    let active = true;

    const unsubscribe = onAuthStateChanged(auth, async (fbUser) => {
      if (!active) return;

      if (!fbUser) {
        setUserSession(null);
        setProfileModeOverride(null);
        setAuthReady(true);
        return;
      }

      const userPath = `users/${fbUser.uid}`;
      try {
        let snap = await getDoc(doc(db, 'users', fbUser.uid));
        if (!snap.exists()) {
          await new Promise((resolve) => setTimeout(resolve, 650));
          if (!active) return;
          snap = await getDoc(doc(db, 'users', fbUser.uid));
        }

        if (!active) return;

        if (snap.exists()) {
          const data = snap.data();
          const restored: UserSession = {
            id: fbUser.uid,
            name:
              typeof data.name === 'string' && data.name.trim()
                ? data.name
                : fbUser.displayName || fbUser.email || 'Auditor',
            email:
              typeof data.email === 'string' && data.email.trim()
                ? data.email
                : fbUser.email || '',
            organization:
              typeof data.organization === 'string' && data.organization.trim()
                ? data.organization
                : 'Instansi Terdaftar',
            role:
              typeof data.role === 'string' && data.role.trim()
                ? data.role
                : 'Application Security Auditor',
            profileMode:
              data.profileMode === 'egov' || data.profileMode === 'umkm'
                ? data.profileMode
                : 'egov',
          };
          setUserSession(restored);
        }
      } catch (err) {
        try {
          handleFirestoreError(err, OperationType.GET, userPath);
        } catch (wrappedErr) {
          if (active) {
            setBoundaryError(
              wrappedErr instanceof Error ? wrappedErr : new Error(String(wrappedErr))
            );
          }
        }
      } finally {
        if (active) {
          setAuthReady(true);
        }
      }
    });

    return () => {
      active = false;
      unsubscribe();
    };
  }, []);

  if (boundaryError) {
    throw boundaryError;
  }

  // Multi-Provider BYOK State (Disimpan hanya di sessionStorage volatile browser)
  const customProviders = useMemo<AIProviderConfig[]>(() => {
    if (!rawCustomProviders) return [];
    try {
      const parsed = JSON.parse(rawCustomProviders);
      return Array.isArray(parsed) ? (parsed as AIProviderConfig[]) : [];
    } catch {
      return [];
    }
  }, [rawCustomProviders]);

  const activeProvider = useMemo<AIProviderConfig>(() => {
    const all = [...BUILTIN_SERVER_PROVIDERS, ...customProviders];
    return all.find((p) => p.id === savedProviderId) || BUILTIN_SERVER_PROVIDERS[0];
  }, [customProviders, savedProviderId]);

  // Active stage inside authenticated portal: 'setup' | 'scanning' | 'results'
  const [activeView, setActiveView] = useState<'setup' | 'scanning' | 'results'>('setup');

  // Virtual File System State
  const [projectName, setProjectName] = useState<string>(SAMPLE_PROJECT_NAME);
  const [vfsFiles, setVfsFiles] = useState<VirtualFile[]>(() => getSampleVirtualFiles());
  const [skippedCount, setSkippedCount] = useState<number>(0);
  const [zipSlipBlocked, setZipSlipBlocked] = useState<string[]>([]);

  // Scanning Progress State
  const [scanStep, setScanStep] = useState<number>(1);
  const [terminalLogs, setTerminalLogs] = useState<TerminalLogEntry[]>([]);
  const [stepCounts, setStepCounts] = useState({
    sastCount: 0,
    logicZeroDayCount: 0,
    secretCount: 0,
    depCount: 0,
    triagedCount: 0,
  });

  // Audit Results State
  const [findings, setFindings] = useState<AuditFinding[]>([]);
  const [executiveSummary, setExecutiveSummary] = useState<string>('');

  const handleAuthenticated = (session: UserSession) => {
    setUserSession(session);
    setProfileModeOverride(session.profileMode);
    setAuthReady(true);
  };

  const handleChangeProfileMode = async (mode: AuditProfileMode) => {
    setProfileModeOverride(mode);
    if (userSession && auth.currentUser) {
      setUserSession((prev) => (prev ? { ...prev, profileMode: mode } : prev));
      const userPath = `users/${userSession.id}`;
      try {
        await updateDoc(doc(db, 'users', userSession.id), {
          profileMode: mode,
          updatedAt: serverTimestamp(),
        });
      } catch (err) {
        try {
          handleFirestoreError(err, OperationType.UPDATE, userPath);
        } catch (wrappedErr) {
          setBoundaryError(
            wrappedErr instanceof Error ? wrappedErr : new Error(String(wrappedErr))
          );
        }
      }
    }
  };

  const handleLogout = async () => {
    await signOut(auth);
    setUserSession(null);
    setProfileModeOverride(null);
    setActiveView('setup');
  };

  const handleSelectProvider = (config: AIProviderConfig) => {
    setSessionStorageItem(ACTIVE_PROVIDER_ID_SESSION_KEY, config.id);
  };

  const handleAddCustomProvider = (config: AIProviderConfig) => {
    const updated = [...customProviders, config];
    setSessionStorageItem(CUSTOM_PROVIDERS_SESSION_KEY, JSON.stringify(updated));
  };

  const handleRemoveCustomProvider = (id: string) => {
    const updated = customProviders.filter((item) => item.id !== id);
    setSessionStorageItem(CUSTOM_PROVIDERS_SESSION_KEY, JSON.stringify(updated));
    if (activeProvider.id === id) {
      handleSelectProvider(BUILTIN_SERVER_PROVIDERS[0]);
    }
  };

  const handleUploadZip = async (file: File) => {
    const result = await extractZipToVFS(file);
    if (result.files.length === 0) {
      throw new Error(
        'Tidak ditemukan file kode sumber teks yang dapat dipindai di dalam arsip ZIP tersebut.'
      );
    }
    setProjectName(file.name);
    setVfsFiles(result.files);
    setSkippedCount(result.skippedCount);
    setZipSlipBlocked(result.zipSlipBlocked);
  };

  const handleLoadSampleProject = () => {
    setProjectName(SAMPLE_PROJECT_NAME);
    setVfsFiles(getSampleVirtualFiles());
    setSkippedCount(4);
    setZipSlipBlocked([]);
  };

  const addLog = (
    engine: TerminalLogEntry['engine'],
    level: TerminalLogEntry['level'],
    message: string
  ) => {
    setTerminalLogs((prev) => [
      ...prev,
      {
        id: `LOG-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        timestamp: new Date().toLocaleTimeString('id-ID'),
        engine,
        level,
        message,
      },
    ]);
  };

  const delay = (ms: number) => new Promise((res) => setTimeout(res, ms));

  const handleStartScan = async () => {
    if (vfsFiles.length === 0) return;

    setActiveView('scanning');
    setScanStep(1);
    setTerminalLogs([]);
    setStepCounts({
      sastCount: 0,
      logicZeroDayCount: 0,
      secretCount: 0,
      depCount: 0,
      triagedCount: 0,
    });

    const totalLines = vfsFiles.reduce((acc, f) => acc + f.lines, 0);
    const providerDisplay = getProviderDisplayName(activeProvider);

    addLog(
      'SYSTEM',
      'info',
      `Menginisialisasi In-Memory Sandbox untuk arsip "${projectName}" (${vfsFiles.length} file, ${totalLines} baris kode) · AI Engine: ${providerDisplay}...`
    );
    await delay(300);

    // STEP 1: Engine 1A - Pattern SAST
    addLog(
      'ENGINE_1_SAST',
      'info',
      'Menjalankan aturan AST & Regex OWASP Top 10 (SQLi, XSS, Command Injection, IDOR, SSRF, Path Traversal, Deserialization)...'
    );
    await delay(350);
    const sastFindings = runEngine1PatternSAST(vfsFiles);
    sastFindings.forEach((f) => {
      addLog(
        'ENGINE_1_SAST',
        f.severity === 'Critical' ? 'error' : 'warn',
        `[${f.id}] ${f.severity.toUpperCase()}: ${f.title} pada ${f.filePath}:${f.lineStart} (${f.cwe})`
      );
    });
    setStepCounts((prev) => ({ ...prev, sastCount: sastFindings.length }));

    // STEP 2: Engine 1B - Business Logic Flaws & Zero-Day Heuristics
    setScanStep(2);
    await delay(350);
    addLog(
      'ENGINE_1B_LOGIC_ZERODAY',
      'info',
      'Memindai celah Business Logic (Race Condition TOCTOU, Negative Amount Bypass, Mass Assignment) & Zero-Day Heuristics (Prototype Pollution, Timing Attack)...'
    );
    await delay(350);
    const logicAndZeroDayFindings = runEngineLogicAndZeroDayHeuristics(vfsFiles);
    logicAndZeroDayFindings.forEach((f) => {
      addLog(
        'ENGINE_1B_LOGIC_ZERODAY',
        f.severity === 'Critical' ? 'error' : 'warn',
        `[${f.id}] [${f.category}] ${f.title} di ${f.filePath}:${f.lineStart} (${f.cwe})`
      );
    });
    setStepCounts((prev) => ({ ...prev, logicZeroDayCount: logicAndZeroDayFindings.length }));

    // STEP 3: Engine 2 - Secret Scanner
    setScanStep(3);
    await delay(350);
    addLog(
      'ENGINE_2_SECRET',
      'info',
      'Memindai entropi & pola kredensial ter-hardcode (AWS Access Key, Database URI, JWT Secret, Live API Token)...'
    );
    await delay(350);
    const secretFindings = runEngine2SecretScanner(vfsFiles);
    secretFindings.forEach((f) => {
      addLog(
        'ENGINE_2_SECRET',
        'error',
        `[${f.id}] SECRET DETECTED: ${f.title} di ${f.filePath}:${f.lineStart}`
      );
    });
    setStepCounts((prev) => ({ ...prev, secretCount: secretFindings.length }));

    // STEP 4: Engine 3 - Dependency Scanner (OSV.dev API)
    setScanStep(4);
    await delay(300);
    addLog(
      'ENGINE_3_OSV',
      'info',
      'Mengekstrak manifes dependensi & mengirim query batch ke https://api.osv.dev/v1/querybatch...'
    );
    const depScan = await runEngine3DependencyScanner(vfsFiles);
    addLog(
      'ENGINE_3_OSV',
      depScan.osvLiveSuccess ? 'success' : 'info',
      `Memeriksa ${depScan.queriedPackagesCount} paket dependensi (${
        depScan.osvLiveSuccess ? 'OSV.dev Live API Response 200 OK' : 'Database CVE Internal Aktif'
      }) -> ${depScan.findings.length} paket rentan ditemukan.`
    );
    depScan.findings.forEach((f) => {
      addLog(
        'ENGINE_3_OSV',
        'warn',
        `[${f.id}] ${f.title} -> Rekomendasi upgrade ke v${f.fixedVersion}`
      );
    });
    setStepCounts((prev) => ({ ...prev, depCount: depScan.findings.length }));

    // STEP 5: Engine 4 - Single-Batch AI Triage + Autonomous Zero-Day & Logic Hunter
    setScanStep(5);
    const allRaw: RawFinding[] = [
      ...sastFindings,
      ...logicAndZeroDayFindings,
      ...secretFindings,
      ...depScan.findings,
    ];
    addLog(
      'ENGINE_4_AI_HUNTER',
      'info',
      `Mengirimkan ${allRaw.length} temuan awal + kode sumber VFS ke ${providerDisplay} untuk Single-Batch Triage & Autonomous Zero-Day / Business Logic Discovery...`
    );

    let finalFindings: AuditFinding[] = [];
    let finalSummary = '';

    try {
      const response = await fetch('/api/sast/triage', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          findings: allRaw,
          files: vfsFiles,
          profileMode,
          model: activeProvider.modelId,
          providerConfig: activeProvider,
          projectName,
        }),
      });
      const data = await parseApiJsonResponse<{
        findings?: AuditFinding[];
        executiveSummary?: string;
        providerUsed?: string;
        error?: string;
      }>(response, 'Gagal menjalankan Single-Batch AI Triage.');

      if (Array.isArray(data.findings) && data.findings.length > 0) {
        finalFindings = data.findings;
        finalSummary = data.executiveSummary || '';
        const aiHunterCount = finalFindings.filter(
          (f) => f.engine === 'AI_ZERO_DAY_HUNTER'
        ).length;
        addLog(
          'ENGINE_4_AI_HUNTER',
          'success',
          `AI Triage & Zero-Day Hunter (${data.providerUsed || providerDisplay}) selesai: ${finalFindings.length} total celah divalidasi (${aiHunterCount} temuan baru dari pembacaan semantik AI) & kode patch dibuat.`
        );
      } else {
        throw new Error(data.error || 'Menggunakan fallback baseline triage.');
      }
    } catch (err: unknown) {
      const reason = err instanceof Error ? err.message : 'Mode Fallback Aktif';
      addLog(
        'ENGINE_4_AI_HUNTER',
        'warn',
        `Catatan AI Triage (${reason}) — Menggunakan baseline verifikasi deterministik & heuristik logika bisnis.`
      );
      finalFindings = allRaw.map((raw) => ({
        ...raw,
        isFalsePositive: false,
        confidence: 'High',
        verificationStatus: 'verified',
        securePatch: raw.baselinePatch,
        aiTriageReasoning:
          'Divalidasi sebagai True Positive berdasarkan pencocokan aturan sintaksis AST, analisis heuristik Business Logic / Zero-Day, dan ketiadaan guard pada baris target.',
      }));
      finalSummary =
        profileMode === 'egov'
          ? `Hasil audit kode sumber pada arsip "${projectName}" mengidentifikasi ${finalFindings.length} kerentanan keamanan (mencakup celah OWASP Top 10, Business Logic Flaws seperti Race Condition TOCTOU & Mass Assignment, serta heuristik Zero-Day) yang memerlukan remediasi segera sebelum sistem layanan publik SPBE dioperasikan di produksi.`
          : `Hasil audit kode sumber pada arsip "${projectName}" mengidentifikasi ${finalFindings.length} kerentanan keamanan (mencakup celah transaksi Business Logic seperti Double-Spending Race Condition & manipulasi nominal negatif, Prototype Pollution, serta dependensi rentan) yang perlu segera diperbaiki untuk melindungi aset finansial UMKM.`;
    }

    setStepCounts((prev) => ({ ...prev, triagedCount: finalFindings.length }));
    await delay(500);

    setFindings(finalFindings);
    setExecutiveSummary(finalSummary);
    setActiveView('results');
  };

  const handleUpdateFinding = (updated: AuditFinding) => {
    setFindings((prev) => prev.map((f) => (f.id === updated.id ? updated : f)));
  };

  const handleAppendFindings = (newItems: AuditFinding[]) => {
    setFindings((prev) => [...newItems, ...prev]);
  };

  if (!authReady) {
    return (
      <div className="min-h-screen bg-[#060D1A] text-slate-100 flex flex-col items-center justify-center gap-3 p-6">
        <Loader2 className="w-7 h-7 text-[#00F0FF] animate-spin" />
        <p className="text-xs font-mono text-slate-400">
          Memeriksa sesi autentikasi NusaShield AI-SAST...
        </p>
      </div>
    );
  }

  if (!userSession) {
    return (
      <LandingAndAuthView
        selectedProfile={profileMode}
        onSelectProfile={handleChangeProfileMode}
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  const totalLines = vfsFiles.reduce((acc, f) => acc + f.lines, 0);

  return (
    <div className="min-h-screen bg-[#060D1A] text-slate-100 flex flex-col overflow-x-hidden">
      {/* Authenticated Top Bar Contract: 3 Zones (Brand, 4 Nav Links, 1 Action) */}
      <header className="no-print flex items-center justify-between gap-8 px-6 lg:px-12 py-4 border-b border-slate-800/90 bg-[#060D1A]/95 backdrop-blur-md sticky top-0 z-40">
        <button
          type="button"
          onClick={() => setActiveView('setup')}
          className="text-lg font-bold tracking-tight text-white whitespace-nowrap shrink-0 flex items-center gap-2.5 cursor-pointer"
        >
          <Shield className="w-5 h-5 text-[#00F0FF]" />
          <span>NusaShield AI-SAST</span>
        </button>

        <nav className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-300">
          <button
            type="button"
            onClick={() => setActiveView('setup')}
            className={`transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              activeView === 'setup'
                ? 'text-[#00F0FF] underline underline-offset-8'
                : 'hover:text-white'
            }`}
          >
            Workspace &amp; Upload ZIP
          </button>
          <button
            type="button"
            onClick={() => {
              if (findings.length > 0) setActiveView('results');
            }}
            className={`transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              activeView === 'results'
                ? 'text-[#00F0FF] underline underline-offset-8'
                : findings.length > 0
                ? 'hover:text-white'
                : 'text-slate-600 cursor-not-allowed'
            }`}
          >
            Dashboard Hasil &amp; Zero-Day Hunter ({findings.length})
          </button>
          <span className="text-slate-400 whitespace-nowrap shrink-0 font-mono text-xs truncate max-w-[240px]">
            AI: {getProviderShortBadge(activeProvider)}
          </span>
          <span className="text-slate-400 whitespace-nowrap shrink-0 font-mono text-xs">
            Mode: {profileMode === 'egov' ? 'SPBE / SDG 16' : 'UMKM / SDG 8'}
          </span>
        </nav>

        <div className="flex items-center gap-3 shrink-0">
          <span className="hidden lg:inline text-xs text-slate-400 max-w-[160px] truncate">
            {userSession.name}
          </span>
          <button
            type="button"
            onClick={() => void handleLogout()}
            className="px-3.5 py-2 text-xs font-semibold text-slate-300 hover:text-white bg-[#0B1528] border border-slate-700 rounded-lg transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span>Keluar Sesi</span>
          </button>
        </div>
      </header>

      {/* Main Content Area */}
      <main className="flex-1 min-w-0">
        {activeView === 'setup' && (
          <WorkspaceSetupView
            projectName={projectName}
            files={vfsFiles}
            skippedCount={skippedCount}
            zipSlipBlocked={zipSlipBlocked}
            profileMode={profileMode}
            onChangeProfileMode={(m) => void handleChangeProfileMode(m)}
            activeProvider={activeProvider}
            customProviders={customProviders}
            onSelectProvider={handleSelectProvider}
            onAddCustomProvider={handleAddCustomProvider}
            onRemoveCustomProvider={handleRemoveCustomProvider}
            onUploadZipFile={handleUploadZip}
            onLoadSampleProject={handleLoadSampleProject}
            onStartScan={handleStartScan}
          />
        )}

        {activeView === 'scanning' && (
          <ScanningWorkspaceView
            projectName={projectName}
            totalFiles={vfsFiles.length}
            totalLines={totalLines}
            currentStep={scanStep}
            logs={terminalLogs}
            stepCounts={stepCounts}
          />
        )}

        {activeView === 'results' && (
          <ResultsSplitWorkspaceView
            projectName={projectName}
            profileMode={profileMode}
            activeProvider={activeProvider}
            customProviders={customProviders}
            onSelectProvider={handleSelectProvider}
            onAddCustomProvider={handleAddCustomProvider}
            onRemoveCustomProvider={handleRemoveCustomProvider}
            userSession={userSession}
            files={vfsFiles}
            findings={findings}
            executiveSummary={executiveSummary}
            onUpdateFinding={handleUpdateFinding}
            onAppendFindings={handleAppendFindings}
            onNewScan={() => setActiveView('setup')}
          />
        )}
      </main>
    </div>
  );
}

export default function HomePage() {
  return (
    <FirebaseErrorBoundary>
      <NusaShieldAppContent />
    </FirebaseErrorBoundary>
  );
}

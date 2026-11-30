'use client';

import React, { useRef, useState } from 'react';
import {
  UploadCloud,
  FileArchive,
  Play,
  FileCode2,
  AlertTriangle,
  Sparkles,
  Building2,
  Store,
  Eye,
} from 'lucide-react';
import {
  AIProviderConfig,
  AuditProfileMode,
  VirtualFile,
} from '@/lib/types';
import AIProviderManagerPanel from './AIProviderManagerPanel';

interface WorkspaceSetupViewProps {
  projectName: string;
  files: VirtualFile[];
  skippedCount: number;
  zipSlipBlocked: string[];
  profileMode: AuditProfileMode;
  onChangeProfileMode: (mode: AuditProfileMode) => void;
  activeProvider: AIProviderConfig;
  customProviders: AIProviderConfig[];
  onSelectProvider: (config: AIProviderConfig) => void;
  onAddCustomProvider: (config: AIProviderConfig) => void;
  onRemoveCustomProvider: (id: string) => void;
  onUploadZipFile: (file: File) => Promise<void>;
  onLoadSampleProject: () => void;
  onStartScan: () => void;
}

export default function WorkspaceSetupView({
  projectName,
  files,
  skippedCount,
  zipSlipBlocked,
  profileMode,
  onChangeProfileMode,
  activeProvider,
  customProviders,
  onSelectProvider,
  onAddCustomProvider,
  onRemoveCustomProvider,
  onUploadZipFile,
  onLoadSampleProject,
  onStartScan,
}: WorkspaceSetupViewProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [uploadError, setUploadError] = useState('');
  const [isExtracting, setIsExtracting] = useState(false);
  const [previewFilePath, setPreviewFilePath] = useState<string>('');

  const activePreviewFile =
    files.find((f) => f.path === previewFilePath) || files[0] || null;

  const totalLines = files.reduce((acc, f) => acc + f.lines, 0);
  const totalBytes = files.reduce((acc, f) => acc + f.size, 0);

  const handleFileProcess = async (file: File) => {
    setUploadError('');
    if (!file.name.toLowerCase().endsWith('.zip')) {
      setUploadError('Format file tidak didukung. Harap unggah file arsip berekstensi .zip.');
      return;
    }
    setIsExtracting(true);
    try {
      await onUploadZipFile(file);
    } catch (err: unknown) {
      setUploadError(
        err instanceof Error ? err.message : 'Gagal mengekstrak file ZIP di memori browser.'
      );
    } finally {
      setIsExtracting(false);
    }
  };

  const handleDrop = async (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const droppedFile = e.dataTransfer.files?.[0];
    if (droppedFile) {
      await handleFileProcess(droppedFile);
    }
  };

  return (
    <div className="max-w-[1380px] w-full min-w-0 mx-auto px-4 sm:px-6 lg:px-12 py-8 space-y-8 overflow-x-hidden">
      {/* Top Row: Multi-Provider AI Gateway (BYOK + Server Quota) + Profile Mode Selector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start min-w-0">
        <div className="lg:col-span-7 min-w-0 overflow-hidden">
          <AIProviderManagerPanel
            activeProvider={activeProvider}
            customProviders={customProviders}
            onSelectProvider={onSelectProvider}
            onAddCustomProvider={onAddCustomProvider}
            onRemoveCustomProvider={onRemoveCustomProvider}
          />
        </div>

        {/* Mode Profil Audit Card */}
        <div className="lg:col-span-5 min-w-0 overflow-hidden bg-[#0B1528] border border-slate-800 rounded-2xl p-6 flex flex-col justify-between space-y-4">
          <div className="border-b border-slate-800 pb-4">
            <h2 className="text-base font-bold text-white">Mode Profil Audit &amp; Konteks SDG</h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Menyesuaikan fokus kepatuhan &amp; bahasa Ringkasan Eksekutif pada Laporan Akhir
            </p>
          </div>

          <div className="space-y-3">
            <button
              type="button"
              onClick={() => onChangeProfileMode('egov')}
              className={`w-full text-left p-3.5 rounded-xl border transition-all cursor-pointer flex items-start gap-3 ${
                profileMode === 'egov'
                  ? 'bg-[#0E1E38] border-[#00F0FF]'
                  : 'bg-[#060D1A] border-slate-800 hover:border-slate-700'
              }`}
            >
              <Building2 className="w-5 h-5 text-[#00F0FF] shrink-0 mt-0.5" />
              <div>
                <div className="text-xs font-bold text-white">
                  Layanan Publik / e-Gov (SDG 16 — Smart Governance)
                </div>
                <p className="text-xs text-slate-400 mt-0.5">
                  Standar SPBE, BSSN, &amp; UU PDP untuk Kepala Dinas / Pengelola Portal Pemerintah.
                </p>
              </div>
            </button>

            <button
              type="button"
              onClick={() => onChangeProfileMode('umkm')}
              className={`w-full text-left p-3.5 rounded-xl border transition-all cursor-pointer flex items-start gap-3 ${
                profileMode === 'umkm'
                  ? 'bg-[#0E1E38] border-[#10B981]'
                  : 'bg-[#060D1A] border-slate-800 hover:border-slate-700'
              }`}
            >
              <Store className="w-5 h-5 text-[#10B981] shrink-0 mt-0.5" />
              <div>
                <div className="text-xs font-bold text-white">
                  UMKM / Startup Digital (SDG 8 — Digital Empowerment)
                </div>
                <p className="text-xs text-slate-400 mt-0.5">
                  Fokus keamanan transaksi finansial, API payment gateway, &amp; perlindungan data
                  pelanggan.
                </p>
              </div>
            </button>
          </div>
        </div>
      </div>

      {/* Stage 2: Drag-and-Drop ZIP Uploader + Sample Vulnerable Project Loader */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 min-w-0">
        <div className="lg:col-span-6 min-w-0 overflow-hidden bg-[#0B1528] border border-slate-800 rounded-2xl p-6 space-y-5 flex flex-col justify-between">
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-lg font-bold text-white">
                  Unggah Arsip Kode Sumber (.zip)
                </h2>
                <p className="text-xs text-slate-400">
                  Maksimal 20 MB · Validasi Anti-Zip Slip aktif · Otomatis abaikan node_modules,
                  vendor, .git, dist
                </p>
              </div>
              <FileArchive className="w-5 h-5 text-[#00F0FF]" />
            </div>

            {/* Drag and Drop Zone */}
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setIsDragging(true);
              }}
              onDragLeave={() => setIsDragging(false)}
              onDrop={handleDrop}
              onClick={() => fileInputRef.current?.click()}
              className={`border-2 border-dashed rounded-xl p-8 text-center transition-all cursor-pointer ${
                isDragging
                  ? 'border-[#00F0FF] bg-[#0E1E38]/60'
                  : 'border-slate-700 hover:border-[#00F0FF]/70 bg-[#060D1A]/70'
              }`}
            >
              <input
                ref={fileInputRef}
                type="file"
                accept=".zip,application/zip"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  e.target.value = '';
                  if (f) handleFileProcess(f);
                }}
              />
              <UploadCloud className="w-10 h-10 text-[#00F0FF] mx-auto mb-3" />
              <div className="text-sm font-semibold text-white">
                {isExtracting
                  ? 'Mengekstrak arsip ke Virtual File System...'
                  : 'Seret & Lepas file .zip proyek di sini, atau klik untuk memilih file'}
              </div>
              <p className="text-xs text-slate-400 mt-1.5 font-mono">
                Mendukung proyek JavaScript/TypeScript, PHP, Python, Go, Java, package.json,
                requirements.txt, composer.json
              </p>
            </div>

            {uploadError && (
              <div className="p-3 rounded-lg bg-rose-950/50 border border-rose-800 text-xs text-rose-300 flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>{uploadError}</span>
              </div>
            )}

            {zipSlipBlocked.length > 0 && (
              <div className="p-3 rounded-lg bg-amber-950/50 border border-amber-800 text-xs text-amber-300">
                Proteksi Anti-Zip Slip memblokir {zipSlipBlocked.length} path mencurigakan:{' '}
                {zipSlipBlocked.join(', ')}
              </div>
            )}
          </div>

          {/* Mandatory 1-Click Sample Vulnerable Project Button for Evaluators */}
          <div className="p-4 rounded-xl bg-[#071E2E] border border-[#00F0FF]/40 space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-bold text-[#00F0FF] flex items-center gap-1.5">
                <Sparkles className="w-4 h-4" />
                Fitur Uji Cepat
              </span>
              <span className="text-xs font-mono text-slate-300">6 File Multi-Bahasa</span>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">
              Muat simulasi proyek <span className="font-mono text-white">portal-spbe-umkm-terpadu.zip</span>{' '}
              yang berisi contoh nyata celah SQL Injection, Reflected XSS, Command Injection, IDOR,
              SSRF, Hardcoded Secret, dan Dependency CVE rentan.
            </p>
            <div className="flex flex-col sm:flex-row gap-3 pt-1">
              <button
                type="button"
                onClick={onLoadSampleProject}
                className="flex-1 py-2.5 px-4 bg-[#112240] hover:bg-[#1A3058] text-[#00F0FF] border border-[#00F0FF]/50 font-semibold text-xs rounded-lg transition-colors cursor-pointer"
              >
                Gunakan Sampel Source Code Rentan (Simulasi ZIP)
              </button>

              {files.length > 0 && (
                <button
                  type="button"
                  onClick={onStartScan}
                  className="py-2.5 px-5 bg-[#00F0FF] hover:bg-[#00F0FF]/90 text-[#060D1A] font-bold text-xs rounded-lg transition-colors flex items-center justify-center gap-2 cursor-pointer whitespace-nowrap shrink-0"
                >
                  <Play className="w-4 h-4 fill-current" />
                  <span>Mulai Pindai ({files.length} File)</span>
                </button>
              )}
            </div>
          </div>
        </div>

        {/* Virtual File System (VFS) In-Memory Inspector */}
        <div className="lg:col-span-6 min-w-0 overflow-hidden bg-[#0B1528] border border-slate-800 rounded-2xl p-6 flex flex-col justify-between space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800 pb-4 min-w-0">
            <div className="min-w-0 flex-1">
              <h2 className="text-lg font-bold text-white flex items-center gap-2">
                <FileCode2 className="w-5 h-5 text-[#10B981] shrink-0" />
                <span className="truncate">In-Memory Virtual File System (VFS)</span>
              </h2>
              <p className="text-xs text-slate-400 font-mono tabular-nums mt-0.5 break-words">
                Arsip: {projectName || 'Belum ada arsip'} · {files.length} file aktif ·{' '}
                {totalLines.toLocaleString('id-ID')} baris · {(totalBytes / 1024).toFixed(1)} KB
                {skippedCount > 0 ? ` · ${skippedCount} file binary/vendor diabaikan` : ''}
              </p>
            </div>

            {files.length > 0 && (
              <button
                type="button"
                onClick={onStartScan}
                className="px-4 py-2 bg-[#10B981] hover:bg-[#10B981]/90 text-[#060D1A] font-bold text-xs rounded-lg transition-colors flex items-center gap-2 cursor-pointer whitespace-nowrap shrink-0"
              >
                <Play className="w-3.5 h-3.5 fill-current" />
                <span>Mulai Pindai Sekarang</span>
              </button>
            )}
          </div>

          {files.length === 0 ? (
            <div className="flex-1 flex flex-col items-center justify-center py-12 text-center space-y-3">
              <FileCode2 className="w-10 h-10 text-slate-600" />
              <div className="text-sm font-semibold text-slate-300">
                Virtual File System Masih Kosong
              </div>
              <p className="text-xs text-slate-400 max-w-md">
                Unggah file <span className="font-mono">.zip</span> Anda atau klik tombol{' '}
                <strong className="text-[#00F0FF]">
                  &ldquo;Gunakan Sampel Source Code Rentan (Simulasi ZIP)&rdquo;
                </strong>{' '}
                untuk memuat kode sumber ke memori browser.
              </p>
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-12 gap-4 flex-1 min-h-[290px] min-w-0">
              {/* File List */}
              <div className="sm:col-span-5 min-w-0 bg-[#060D1A] border border-slate-800 rounded-xl p-2.5 space-y-1 overflow-y-auto max-h-[300px]">
                {files.map((f) => {
                  const isSelected = activePreviewFile?.path === f.path;
                  return (
                    <button
                      key={f.path}
                      type="button"
                      onClick={() => setPreviewFilePath(f.path)}
                      className={`w-full text-left px-3 py-2 rounded-lg text-xs font-mono transition-colors flex items-center justify-between gap-2 cursor-pointer min-w-0 ${
                        isSelected
                          ? 'bg-[#112240] text-[#00F0FF]'
                          : 'text-slate-300 hover:bg-slate-900'
                      }`}
                    >
                      <span className="truncate min-w-0">{f.path}</span>
                      <span className="text-[11px] text-slate-500 shrink-0 tabular-nums">
                        {f.lines}L
                      </span>
                    </button>
                  );
                })}
              </div>

              {/* Code Preview */}
              <div className="sm:col-span-7 min-w-0 bg-[#060D1A] border border-slate-800 rounded-xl overflow-hidden flex flex-col max-h-[300px]">
                <div className="px-3.5 py-2 bg-[#091326] border-b border-slate-800 flex items-center justify-between gap-2 text-xs font-mono text-slate-400 min-w-0">
                  <span className="flex items-center gap-1.5 text-slate-200 truncate min-w-0">
                    <Eye className="w-3.5 h-3.5 text-[#00F0FF] shrink-0" />
                    <span className="truncate">{activePreviewFile?.path}</span>
                  </span>
                  <span className="tabular-nums shrink-0">{activePreviewFile?.language}</span>
                </div>
                <pre className="p-3.5 text-[11px] font-mono text-slate-300 max-w-full overflow-auto flex-1 leading-relaxed">
                  <code className="block max-w-full">
                    {activePreviewFile?.content
                      .split('\n')
                      .map((line, i) => `${String(i + 1).padStart(2, ' ')} | ${line}`)
                      .join('\n')}
                  </code>
                </pre>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

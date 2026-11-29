'use client';

import React, { useEffect, useState } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import {
  BookOpen,
  X,
  ExternalLink,
  Copy,
  Check,
  ShieldCheck,
  ArrowRight,
  KeyRound,
  AlertCircle,
  Globe,
  Cpu,
} from 'lucide-react';
import {
  EXTERNAL_PROVIDER_PRESETS,
  PROVIDER_DOCUMENTATION_GUIDES,
} from '@/lib/ai-providers-catalog';
import { AIProviderId } from '@/lib/types';

export type DocTabId = AIProviderId | 'security';

interface ProviderDocsModalProps {
  isOpen: boolean;
  activeTab: DocTabId;
  onSelectTab: (tab: DocTabId) => void;
  onClose: () => void;
  onConfigureProvider: (
    providerId: AIProviderId,
    overrides?: { label?: string; baseUrl?: string; modelId?: string }
  ) => void;
}

export default function ProviderDocsModal({
  isOpen,
  activeTab,
  onSelectTab,
  onClose,
  onConfigureProvider,
}: ProviderDocsModalProps) {
  const [copiedValue, setCopiedValue] = useState<string | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  const handleCopy = async (value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedValue(value);
      setTimeout(() => {
        setCopiedValue((prev) => (prev === value ? null : prev));
      }, 2000);
    } catch {
      // Clipboard API may be restricted in some sandbox contexts
    }
  };

  const activeGuide =
    activeTab !== 'security'
      ? PROVIDER_DOCUMENTATION_GUIDES.find((g) => g.providerId === activeTab) ||
        PROVIDER_DOCUMENTATION_GUIDES[0]
      : null;

  const activePreset =
    activeTab !== 'security'
      ? EXTERNAL_PROVIDER_PRESETS.find((p) => p.id === activeTab)
      : null;

  return (
    <AnimatePresence>
      {isOpen && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.16 }}
          onClick={onClose}
          role="dialog"
          aria-modal="true"
          aria-labelledby="provider-docs-title"
          className="fixed inset-0 z-[70] bg-black/75 backdrop-blur-sm flex items-center justify-center p-4 sm:p-6"
        >
          <motion.div
            initial={{ opacity: 0, y: 12, scale: 0.98 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 8, scale: 0.98 }}
            transition={{ duration: 0.18, ease: [0.16, 1, 0.3, 1] }}
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-4xl max-h-[88vh] bg-[#0B1528] border border-slate-800 rounded-2xl flex flex-col overflow-hidden shadow-2xl"
          >
            {/* Modal Header */}
            <div className="flex items-center justify-between gap-4 px-6 py-4 border-b border-slate-800 shrink-0">
              <div className="min-w-0">
                <h2
                  id="provider-docs-title"
                  className="text-base font-bold text-white flex items-center gap-2"
                >
                  <BookOpen className="w-4 h-4 text-[#00F0FF] shrink-0" />
                  <span className="truncate">Dokumentasi Pengambilan API Key Provider AI</span>
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Panduan langkah demi langkah mendapatkan kunci API &amp; menghubungkan model AI pilihan Anda ke NusaShield
                </p>
              </div>
              <button
                type="button"
                onClick={onClose}
                aria-label="Tutup dokumentasi API Key"
                className="p-2 rounded-lg bg-[#060D1A] border border-slate-700 text-slate-400 hover:text-white transition-colors cursor-pointer shrink-0"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Body: 2-Column Documentation Layout */}
            <div className="flex flex-col md:flex-row flex-1 min-h-0 overflow-hidden">
              {/* Left Navigation Sidebar */}
              <nav
                aria-label="Daftar Provider AI"
                className="md:w-60 shrink-0 border-b md:border-b-0 md:border-r border-slate-800 bg-[#060D1A]/70 p-3 overflow-x-auto md:overflow-y-auto"
              >
                <div className="flex md:flex-col gap-1.5">
                  <div className="hidden md:block px-2.5 pt-1 pb-2 text-[11px] font-medium text-slate-400">
                    Layanan Didukung
                  </div>
                  {PROVIDER_DOCUMENTATION_GUIDES.map((guide) => {
                    const preset = EXTERNAL_PROVIDER_PRESETS.find((p) => p.id === guide.providerId);
                    const isActive = activeTab === guide.providerId;
                    return (
                      <button
                        key={guide.providerId}
                        type="button"
                        onClick={() => onSelectTab(guide.providerId)}
                        className={`px-3 py-2.5 rounded-lg text-left transition-colors cursor-pointer whitespace-nowrap md:whitespace-normal shrink-0 flex items-center justify-between gap-2 ${
                          isActive
                            ? 'bg-[#112240] text-[#00F0FF] border border-[#00F0FF]/50'
                            : 'text-slate-300 hover:bg-[#0B1528] hover:text-white border border-transparent'
                        }`}
                      >
                        <div className="min-w-0">
                          <div className="text-xs font-semibold truncate">
                            {preset?.shortName || guide.title}
                          </div>
                          <div className="hidden md:block text-[11px] font-mono text-slate-400 truncate mt-0.5">
                            {guide.keyPrefix}
                          </div>
                        </div>
                      </button>
                    );
                  })}

                  <div className="hidden md:block border-t border-slate-800 my-2" />

                  <button
                    type="button"
                    onClick={() => onSelectTab('security')}
                    className={`px-3 py-2.5 rounded-lg text-left transition-colors cursor-pointer whitespace-nowrap md:whitespace-normal shrink-0 flex items-center gap-2 ${
                      activeTab === 'security'
                        ? 'bg-[#112240] text-[#10B981] border border-[#10B981]/50'
                        : 'text-slate-300 hover:bg-[#0B1528] hover:text-white border border-transparent'
                    }`}
                  >
                    <ShieldCheck className="w-3.5 h-3.5 shrink-0 text-[#10B981]" />
                    <span className="text-xs font-semibold">Privasi &amp; Keamanan Key</span>
                  </button>
                </div>
              </nav>

              {/* Right Content Pane */}
              <div className="flex-1 overflow-y-auto p-6 space-y-6">
                {activeTab === 'security' ? (
                  <div className="space-y-6">
                    <div className="space-y-1.5">
                      <h3 className="text-lg font-bold text-white">
                        Bagaimana NusaShield Melindungi API Key Pribadi Anda?
                      </h3>
                      <p className="text-sm text-slate-300 leading-relaxed">
                        Arsitektur Bring Your Own Key (BYOK) dirancang agar kredensial Anda tetap berada di kendali browser Anda sendiri tanpa penyimpanan permanen di server.
                      </p>
                    </div>

                    <div className="divide-y divide-slate-800 border border-slate-800 rounded-xl bg-[#060D1A]">
                      <div className="p-4 space-y-1">
                        <div className="text-xs font-semibold text-[#10B981]">
                          01. Penyimpanan Sementara di sessionStorage Tab Browser
                        </div>
                        <p className="text-xs text-slate-300 leading-relaxed">
                          API Key pribadi hanya disimpan di memori sesi tab browser Anda (<code className="font-mono text-[#00F0FF]">sessionStorage</code>). Begitu Anda menutup tab atau melakukan logout, kunci otomatis terhapus dari browser.
                        </p>
                      </div>
                      <div className="p-4 space-y-1">
                        <div className="text-xs font-semibold text-[#10B981]">
                          02. Penerusan Proxy HTTPS Tanpa Pencatatan (Zero-Log)
                        </div>
                        <p className="text-xs text-slate-300 leading-relaxed">
                          Permintaan AI diteruskan melalui server proxy internal untuk menghindari blokir CORS browser dan tidak pernah ditulis ke database, file lokal, atau log server.
                        </p>
                      </div>
                      <div className="p-4 space-y-1">
                        <div className="text-xs font-semibold text-[#10B981]">
                          03. Proteksi Anti-SSRF untuk Endpoint Kustom
                        </div>
                        <p className="text-xs text-slate-300 leading-relaxed">
                          Saat menggunakan 9Router atau Custom OpenAI-Compatible, sistem memvalidasi bahwa Base URL wajib memakai HTTPS publik, menolak redirect lintas host, dan memblokir alamat jaringan privat (localhost, 127.0.0.1, 10.x, 169.254.x).
                        </p>
                      </div>
                      <div className="p-4 space-y-1">
                        <div className="text-xs font-semibold text-[#10B981]">
                          04. Rekomendasi Praktik Terbaik untuk Pengguna
                        </div>
                        <p className="text-xs text-slate-300 leading-relaxed">
                          Buat API Key khusus untuk sesi audit SAST dengan batas pengeluaran (spending limit) bulanan di dashboard provider Anda, dan lakukan rotasi atau pencabutan kunci secara berkala setelah proyek audit selesai.
                        </p>
                      </div>
                    </div>
                  </div>
                ) : activeGuide && activePreset ? (
                  <div className="space-y-6">
                    {/* Title & Clean Unboxed Metadata */}
                    <div className="space-y-2">
                      <h3 className="text-lg font-bold text-white">{activeGuide.title}</h3>
                      <p className="text-xs text-slate-300 leading-relaxed">
                        {activeGuide.subtitle}
                      </p>
                      <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400 pt-1">
                        <span className="font-mono">Format: {activeGuide.keyPrefix}</span>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono">Base URL: {activePreset.defaultBaseUrl}</span>
                      </div>
                    </div>

                    {/* Portal Link Action Row */}
                    <div className="p-4 rounded-xl bg-[#060D1A] border border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      <div className="min-w-0 space-y-0.5">
                        <div className="text-xs font-semibold text-white">
                          Portal Resmi · {activeGuide.consoleName}
                        </div>
                        <div className="text-xs font-mono text-[#00F0FF] truncate">
                          {activeGuide.consoleUrl}
                        </div>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          onClick={() => handleCopy(activeGuide.consoleUrl)}
                          className="px-3 py-2 rounded-lg text-xs font-medium bg-[#0B1528] hover:bg-[#112240] border border-slate-700 text-slate-200 transition-colors flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                        >
                          {copiedValue === activeGuide.consoleUrl ? (
                            <>
                              <Check className="w-3.5 h-3.5 text-[#10B981]" />
                              <span>Tersalin</span>
                            </>
                          ) : (
                            <>
                              <Copy className="w-3.5 h-3.5 text-slate-400" />
                              <span>Salin URL</span>
                            </>
                          )}
                        </button>
                        <a
                          href={activeGuide.consoleUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="px-3.5 py-2 rounded-lg text-xs font-semibold bg-[#00F0FF] hover:bg-[#00F0FF]/90 text-[#060D1A] transition-colors flex items-center gap-1.5 whitespace-nowrap"
                        >
                          <span>Buka Portal</span>
                          <ExternalLink className="w-3.5 h-3.5" />
                        </a>
                      </div>
                    </div>

                    {/* Step-by-Step Instructions */}
                    <div className="space-y-3">
                      <h4 className="text-xs font-semibold text-slate-200 flex items-center gap-2">
                        <KeyRound className="w-3.5 h-3.5 text-[#10B981]" />
                        <span>Langkah Pengambilan API Key</span>
                      </h4>
                      <ol className="space-y-2.5">
                        {activeGuide.steps.map((step, idx) => (
                          <li
                            key={idx}
                            className="flex items-start gap-3 text-xs text-slate-300 leading-relaxed"
                          >
                            <span className="font-mono tabular-nums text-[#00F0FF] font-semibold shrink-0 w-6 pt-0.5">
                              {String(idx + 1).padStart(2, '0')}.
                            </span>
                            <span>{step}</span>
                          </li>
                        ))}
                      </ol>
                    </div>

                    {/* Recommended Models & Billing Note */}
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2 border-t border-slate-800">
                      <div className="space-y-1.5">
                        <div className="text-xs font-semibold text-white flex items-center gap-1.5">
                          <Cpu className="w-3.5 h-3.5 text-[#00F0FF]" />
                          <span>Rekomendasi Model SAST</span>
                        </div>
                        <p className="text-xs text-slate-400 leading-relaxed">
                          {activeGuide.recommendedModelNote}
                        </p>
                        <div className="flex flex-wrap gap-1.5 pt-1">
                          {activePreset.suggestedModels.map((m) => (
                            <button
                              key={m.id}
                              type="button"
                              onClick={() => handleCopy(m.id)}
                              title="Klik untuk menyalin Model ID"
                              className="px-2 py-1 rounded-md text-[11px] font-mono bg-[#060D1A] border border-slate-800 hover:border-[#00F0FF]/60 text-slate-200 transition-colors flex items-center gap-1 cursor-pointer"
                            >
                              <span>{m.id}</span>
                              {copiedValue === m.id && (
                                <Check className="w-3 h-3 text-[#10B981]" />
                              )}
                            </button>
                          ))}
                        </div>
                      </div>

                      <div className="space-y-1.5">
                        <div className="text-xs font-semibold text-white flex items-center gap-1.5">
                          <Globe className="w-3.5 h-3.5 text-[#10B981]" />
                          <span>Catatan Kuota &amp; Billing</span>
                        </div>
                        <p className="text-xs text-slate-400 leading-relaxed">
                          {activeGuide.billingNote}
                        </p>
                      </div>
                    </div>

                    {/* Quick Presets Table for Custom OpenAI-Compatible */}
                    {activeGuide.customQuickPresets && activeGuide.customQuickPresets.length > 0 && (
                      <div className="space-y-2.5 pt-2 border-t border-slate-800">
                        <div className="text-xs font-semibold text-white">
                          Daftar Cepat Layanan OpenAI-Compatible Populer
                        </div>
                        <div className="overflow-x-auto border border-slate-800 rounded-xl bg-[#060D1A]">
                          <table className="w-full text-left border-collapse">
                            <thead>
                              <tr className="border-b border-slate-800 text-[11px] text-slate-400">
                                <th className="py-2.5 px-3 font-medium">Layanan</th>
                                <th className="py-2.5 px-3 font-medium">Base URL</th>
                                <th className="py-2.5 px-3 font-medium">Contoh Model</th>
                                <th className="py-2.5 px-3 font-medium text-right">Aksi</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-800/80 text-xs">
                              {activeGuide.customQuickPresets.map((qp) => (
                                <tr key={qp.name} className="hover:bg-[#0B1528]/80">
                                  <td className="py-2.5 px-3 whitespace-nowrap">
                                    <a
                                      href={qp.consoleUrl}
                                      target="_blank"
                                      rel="noopener noreferrer"
                                      className="font-medium text-white hover:text-[#00F0FF] inline-flex items-center gap-1"
                                    >
                                      <span>{qp.name}</span>
                                      <ExternalLink className="w-3 h-3 text-slate-400" />
                                    </a>
                                  </td>
                                  <td className="py-2.5 px-3 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                                    {qp.baseUrl}
                                  </td>
                                  <td className="py-2.5 px-3 font-mono text-[11px] text-[#00F0FF] whitespace-nowrap">
                                    {qp.sampleModelId}
                                  </td>
                                  <td className="py-2.5 px-3 text-right whitespace-nowrap">
                                    <button
                                      type="button"
                                      onClick={() => {
                                        onConfigureProvider('custom_openai', {
                                          label: qp.name,
                                          baseUrl: qp.baseUrl,
                                          modelId: qp.sampleModelId,
                                        });
                                        onClose();
                                      }}
                                      className="text-[11px] font-semibold text-[#10B981] hover:underline cursor-pointer"
                                    >
                                      Terapkan Preset
                                    </button>
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    )}

                    {/* Troubleshooting */}
                    <div className="space-y-2.5 pt-2 border-t border-slate-800">
                      <h4 className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
                        <AlertCircle className="w-3.5 h-3.5 text-amber-400" />
                        <span>Solusi Kendala Umum (Troubleshooting)</span>
                      </h4>
                      <div className="space-y-2">
                        {activeGuide.troubleshooting.map((item, idx) => (
                          <div
                            key={idx}
                            className="p-3 rounded-lg bg-[#060D1A] border border-slate-800 space-y-1"
                          >
                            <div className="text-xs font-mono font-medium text-amber-300">
                              {item.symptom}
                            </div>
                            <div className="text-xs text-slate-300 leading-relaxed">
                              {item.solution}
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                ) : null}
              </div>
            </div>

            {/* Footer */}
            <div className="px-6 py-3.5 border-t border-slate-800 bg-[#060D1A]/80 flex flex-wrap items-center justify-between gap-3 shrink-0">
              <span className="text-xs text-slate-400">
                Belum memiliki API key pribadi? Anda tetap dapat memakai Kuota Demo Server bawaan.
              </span>
              <div className="flex items-center gap-2.5">
                <button
                  type="button"
                  onClick={onClose}
                  className="px-3.5 py-2 rounded-lg text-xs font-medium bg-[#0B1528] hover:bg-slate-800 border border-slate-700 text-slate-300 transition-colors cursor-pointer whitespace-nowrap"
                >
                  Tutup
                </button>
                {activeTab !== 'security' && activeGuide && (
                  <button
                    type="button"
                    onClick={() => {
                      onConfigureProvider(activeGuide.providerId);
                      onClose();
                    }}
                    className="px-4 py-2 rounded-lg text-xs font-bold bg-[#10B981] hover:bg-[#10B981]/90 text-[#060D1A] transition-colors flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                  >
                    <span>Konfigurasi {activePreset?.shortName || activeGuide.title}</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}

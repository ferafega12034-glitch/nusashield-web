'use client';

import React, { useState } from 'react';
import {
  Cpu,
  CheckCircle2,
  Plus,
  Trash2,
  Eye,
  EyeOff,
  PlugZap,
  Loader2,
  AlertTriangle,
  Lock,
  Globe,
  KeyRound,
  X,
  BookOpen,
  HelpCircle,
} from 'lucide-react';
import {
  BUILTIN_SERVER_PROVIDERS,
  EXTERNAL_PROVIDER_PRESETS,
  getProviderDisplayName,
} from '@/lib/ai-providers-catalog';
import { AIProviderConfig, AIProviderId } from '@/lib/types';
import { parseApiJsonResponse } from '@/lib/utils';
import ProviderDocsModal, { DocTabId } from '@/components/ProviderDocsModal';

interface AIProviderManagerPanelProps {
  activeProvider: AIProviderConfig;
  customProviders: AIProviderConfig[];
  onSelectProvider: (config: AIProviderConfig) => void;
  onAddCustomProvider: (config: AIProviderConfig) => void;
  onRemoveCustomProvider: (id: string) => void;
  compactMode?: boolean;
  onCloseModal?: () => void;
}

export default function AIProviderManagerPanel({
  activeProvider,
  customProviders,
  onSelectProvider,
  onAddCustomProvider,
  onRemoveCustomProvider,
  compactMode = false,
  onCloseModal,
}: AIProviderManagerPanelProps) {
  const [showAddForm, setShowAddForm] = useState<boolean>(false);
  const [selectedPresetId, setSelectedPresetId] = useState<AIProviderId>('anthropic');

  const currentPreset =
    EXTERNAL_PROVIDER_PRESETS.find((p) => p.id === selectedPresetId) ||
    EXTERNAL_PROVIDER_PRESETS[0];

  const [labelInput, setLabelInput] = useState<string>(currentPreset.name);
  const [modelInput, setModelInput] = useState<string>(currentPreset.suggestedModels[0].id);
  const [baseUrlInput, setBaseUrlInput] = useState<string>(currentPreset.defaultBaseUrl);
  const [apiKeyInput, setApiKeyInput] = useState<string>('');
  const [showKey, setShowKey] = useState<boolean>(false);

  const [isTesting, setIsTesting] = useState<boolean>(false);
  const [testResult, setTestResult] = useState<{
    ok: boolean;
    message: string;
    latencyMs?: number;
  } | null>(null);
  const [formError, setFormError] = useState<string>('');
  const [showDocsModal, setShowDocsModal] = useState<boolean>(false);
  const [docsActiveTab, setDocsActiveTab] = useState<DocTabId>('anthropic');

  const openDocsFor = (tab?: DocTabId) => {
    const target: DocTabId =
      tab && tab !== 'server_default'
        ? tab
        : selectedPresetId !== 'server_default'
          ? selectedPresetId
          : 'anthropic';
    setDocsActiveTab(target);
    setShowDocsModal(true);
  };

  const handleSelectPreset = (presetId: AIProviderId) => {
    setSelectedPresetId(presetId);
    const meta = EXTERNAL_PROVIDER_PRESETS.find((p) => p.id === presetId);
    if (meta) {
      setLabelInput(meta.name);
      setModelInput(meta.suggestedModels[0]?.id || '');
      setBaseUrlInput(meta.defaultBaseUrl);
    }
    setTestResult(null);
    setFormError('');
  };

  const handleConfigureFromDocs = (
    providerId: AIProviderId,
    overrides?: { label?: string; baseUrl?: string; modelId?: string }
  ) => {
    handleSelectPreset(providerId);
    if (overrides?.label) setLabelInput(overrides.label);
    if (overrides?.baseUrl) setBaseUrlInput(overrides.baseUrl);
    if (overrides?.modelId) setModelInput(overrides.modelId);
    setShowAddForm(true);
  };

  const buildCandidateConfig = (): AIProviderConfig => ({
    id: `custom-${selectedPresetId}-${Date.now()}`,
    label: labelInput.trim() || currentPreset.name,
    provider: selectedPresetId,
    modelId: modelInput.trim(),
    apiKey: apiKeyInput.trim(),
    baseUrl: currentPreset.editableBaseUrl ? baseUrlInput.trim() : currentPreset.defaultBaseUrl,
  });

  const handleTestConnection = async (configToTest?: AIProviderConfig) => {
    setFormError('');
    setTestResult(null);

    const candidate = configToTest || buildCandidateConfig();
    if (candidate.provider !== 'server_default' && !candidate.apiKey) {
      setFormError('Masukkan API Key provider terlebih dahulu sebelum menguji koneksi.');
      return;
    }
    if (!candidate.modelId) {
      setFormError('Model ID wajib diisi (misal: claude-3-7-sonnet-latest, gpt-4.1, atau deepseek/deepseek-r1).');
      return;
    }
    if (
      (candidate.provider === '9router' || candidate.provider === 'custom_openai') &&
      !candidate.baseUrl?.startsWith('https://')
    ) {
      setFormError('Base URL wajib diawali protokol https:// yang valid.');
      return;
    }

    setIsTesting(true);
    try {
      const res = await fetch('/api/sast/test-provider', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ providerConfig: candidate }),
      });
      const data = await parseApiJsonResponse<{
        ok?: boolean;
        latencyMs?: number;
        providerUsed?: string;
        message?: string;
        error?: string;
      }>(res, 'Koneksi gagal diverifikasi.');
      if (!data.ok) {
        setTestResult({
          ok: false,
          message: data.error || 'Koneksi gagal diverifikasi.',
        });
      } else {
        setTestResult({
          ok: true,
          latencyMs: data.latencyMs,
          message: `${data.providerUsed}: ${data.message}`,
        });
      }
    } catch (err: unknown) {
      setTestResult({
        ok: false,
        message: err instanceof Error ? err.message : 'Gagal menghubungi server proxy uji koneksi.',
      });
    } finally {
      setIsTesting(false);
    }
  };

  const handleSaveCustomProvider = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError('');

    if (!apiKeyInput.trim()) {
      setFormError('API Key wajib diisi untuk menghubungkan provider eksternal.');
      return;
    }
    if (!modelInput.trim()) {
      setFormError('Model ID wajib diisi.');
      return;
    }
    if (
      currentPreset.editableBaseUrl &&
      !baseUrlInput.trim().toLowerCase().startsWith('https://')
    ) {
      setFormError('Base URL kustom wajib menggunakan protokol https://.');
      return;
    }

    const newConfig = buildCandidateConfig();
    onAddCustomProvider(newConfig);
    onSelectProvider(newConfig);

    // Reset sensitive input field after saving to session state
    setApiKeyInput('');
    setShowKey(false);
    setTestResult(null);
    setShowAddForm(false);
  };

  return (
    <div className="bg-[#0B1528] border border-slate-800 rounded-2xl p-6 space-y-5">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-4">
        <div className="min-w-0">
          <h2 className="text-base font-bold text-white flex items-center gap-2">
            <Cpu className="w-4 h-4 text-[#00F0FF] shrink-0" />
            <span>Multi-Provider AI Engine (Bawaan &amp; BYOK API Key)</span>
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Gunakan kuota server bawaan atau hubungkan Claude, ChatGPT, OpenRouter, 9Router, &amp;
            Gemini key pribadi Anda
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => openDocsFor(showAddForm ? selectedPresetId : 'anthropic')}
            className="px-3 py-2 rounded-lg text-xs font-semibold bg-[#060D1A] hover:bg-[#112240] border border-slate-700 text-slate-200 transition-colors flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
          >
            <BookOpen className="w-3.5 h-3.5 text-[#00F0FF]" />
            <span>Panduan API Key</span>
          </button>

          <button
            type="button"
            onClick={() => {
              setShowAddForm((v) => !v);
              setTestResult(null);
              setFormError('');
            }}
            className="px-3.5 py-2 rounded-lg text-xs font-bold bg-[#00F0FF] hover:bg-[#00F0FF]/90 text-[#060D1A] transition-colors flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>{showAddForm ? 'Tutup Form Provider' : 'Hubungkan AI Sendiri (API Key)'}</span>
          </button>

          {onCloseModal && (
            <button
              type="button"
              onClick={onCloseModal}
              aria-label="Tutup panel provider"
              className="p-2 rounded-lg bg-[#060D1A] border border-slate-700 text-slate-400 hover:text-white cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          )}
        </div>
      </div>

      {/* Active Engine Summary Line (Unboxed clean metadata) */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
        <div className="text-slate-300">
          <span className="text-slate-400">Engine Aktif:</span>{' '}
          <span className="text-[#00F0FF] font-semibold">
            {getProviderDisplayName(activeProvider)}
          </span>
        </div>
        <button
          type="button"
          onClick={() => handleTestConnection(activeProvider)}
          disabled={isTesting}
          className="text-xs font-mono text-[#10B981] hover:underline flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
        >
          {isTesting && !showAddForm ? (
            <>
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
              <span>Menguji koneksi...</span>
            </>
          ) : (
            <>
              <PlugZap className="w-3.5 h-3.5" />
              <span>Uji Koneksi Engine Aktif</span>
            </>
          )}
        </button>
      </div>

      {/* Test result outside add form */}
      {!showAddForm && testResult && (
        <div
          className={`p-3 rounded-xl border text-xs flex items-start gap-2 ${
            testResult.ok
              ? 'bg-emerald-950/50 border-[#10B981]/70 text-emerald-200'
              : 'bg-rose-950/50 border-rose-700 text-rose-200'
          }`}
        >
          {testResult.ok ? (
            <CheckCircle2 className="w-4 h-4 text-[#10B981] shrink-0 mt-0.5" />
          ) : (
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
          )}
          <div className="space-y-0.5">
            <div>{testResult.message}</div>
            {testResult.latencyMs !== undefined && (
              <div className="text-[11px] font-mono text-emerald-400 tabular-nums">
                Latensi respons: {testResult.latencyMs} ms
              </div>
            )}
          </div>
        </div>
      )}

      {/* Built-in Server Quota Options */}
      <div className="space-y-2.5">
        <div className="text-[11px] font-mono text-slate-400">
          KUOTA DEMO SERVER BAWAAN (TANPA PERLU API KEY)
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          {BUILTIN_SERVER_PROVIDERS.map((builtin) => {
            const isSelected = activeProvider.id === builtin.id;
            const isDeep = builtin.thinkingMode === 'deep';
            return (
              <button
                key={builtin.id}
                type="button"
                onClick={() => {
                  onSelectProvider(builtin);
                  setTestResult(null);
                }}
                className={`text-left p-3.5 rounded-xl border transition-all cursor-pointer ${
                  isSelected
                    ? 'bg-[#0E1E38] border-[#00F0FF]'
                    : 'bg-[#060D1A] border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between mb-1 gap-2">
                  <span className="text-xs font-bold text-white truncate">
                    {builtin.label}
                  </span>
                  <span className="text-[11px] font-mono text-[#10B981] shrink-0">
                    {isSelected ? 'Aktif' : 'Kuota Server'}
                  </span>
                </div>
                <div className="text-[11px] font-mono text-[#00F0FF] mb-1.5">
                  {builtin.modelId} · {isDeep ? 'Penalaran XHIGH' : 'Penalaran LOW'}
                </div>
                <p className="text-xs text-slate-300">
                  {isDeep
                    ? 'Model gratis yang sama dengan penalaran maksimal untuk Deep Scan Taint & Zero-Day Logic Hunter.'
                    : 'Pemindaian cepat & latensi rendah untuk Single-Batch Triage dan respons AI Security Copilot.'}
                </p>
              </button>
            );
          })}
        </div>
      </div>

      {/* Saved User BYOK Custom Providers */}
      {customProviders.length > 0 && (
        <div className="space-y-2.5 pt-1">
          <div className="text-[11px] font-mono text-slate-400">
            PROVIDER AI PRIBADI TERHUBUNG ({customProviders.length} PROFIL DI SESI BROWSER)
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {customProviders.map((cfg) => {
              const isSelected = activeProvider.id === cfg.id;
              const maskedKey = cfg.apiKey
                ? `${cfg.apiKey.slice(0, 6)}••••${cfg.apiKey.slice(-4)}`
                : 'Key tersimpan';

              return (
                <div
                  key={cfg.id}
                  onClick={() => {
                    onSelectProvider(cfg);
                    setTestResult(null);
                  }}
                  className={`p-3.5 rounded-xl border transition-all cursor-pointer flex items-start justify-between gap-3 ${
                    isSelected
                      ? 'bg-[#0E1E38] border-[#10B981]'
                      : 'bg-[#060D1A] border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="min-w-0 space-y-1">
                    <div className="text-xs font-bold text-white truncate">{cfg.label}</div>
                    <div className="text-[11px] font-mono text-[#00F0FF] truncate">
                      {cfg.modelId}
                    </div>
                    <div className="text-[11px] font-mono text-slate-400 truncate">
                      {cfg.provider} · {maskedKey}
                    </div>
                  </div>
                  <div className="flex flex-col items-end gap-2 shrink-0">
                    <span
                      className={`text-[11px] font-mono ${
                        isSelected ? 'text-[#10B981] font-bold' : 'text-slate-500'
                      }`}
                    >
                      {isSelected ? 'Dipakai' : 'Pilih'}
                    </span>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        onRemoveCustomProvider(cfg.id);
                      }}
                      aria-label={`Hapus provider ${cfg.label}`}
                      className="text-slate-500 hover:text-rose-400 p-1 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Expandable Form: Add New Custom BYOK AI Provider */}
      {showAddForm && (
        <form
          onSubmit={handleSaveCustomProvider}
          className="p-5 rounded-xl bg-[#060D1A] border border-[#00F0FF]/50 space-y-4"
        >
          <div className="space-y-1">
            <div className="text-sm font-bold text-white">
              Tambahkan Koneksi Provider AI Sendiri (BYOK)
            </div>
            <p className="text-xs text-slate-400">
              Pilih Claude, OpenAI/ChatGPT, OpenRouter, 9Router, Gemini key pribadi, atau endpoint
              OpenAI-Compatible lainnya untuk daya audit SAST maksimal.
            </p>
          </div>

          {/* Provider Selector Grid */}
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
            {EXTERNAL_PROVIDER_PRESETS.map((preset) => {
              const active = selectedPresetId === preset.id;
              return (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => handleSelectPreset(preset.id)}
                  className={`px-3 py-2 rounded-lg text-xs font-semibold border transition-colors text-left cursor-pointer whitespace-nowrap truncate ${
                    active
                      ? 'bg-[#112240] border-[#00F0FF] text-[#00F0FF]'
                      : 'bg-[#0B1528] border-slate-800 text-slate-300 hover:border-slate-700'
                  }`}
                >
                  {preset.shortName}
                </button>
              );
            })}
          </div>

          <p className="text-xs text-slate-400 leading-relaxed">{currentPreset.description}</p>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            {/* Label */}
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Nama Profil Koneksi
              </label>
              <input
                type="text"
                value={labelInput}
                onChange={(e) => setLabelInput(e.target.value)}
                placeholder="Misal: Claude Sonnet 4 Kerja"
                className="w-full px-3 py-2 text-xs bg-[#0B1528] border border-slate-700 rounded-lg text-white focus:outline-none focus:border-[#00F0FF]"
              />
            </div>

            {/* Model ID */}
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Model ID (Bisa Ketik Manual)
              </label>
              <input
                type="text"
                value={modelInput}
                onChange={(e) => setModelInput(e.target.value)}
                placeholder="contoh: claude-3-7-sonnet-latest"
                className="w-full px-3 py-2 text-xs font-mono bg-[#0B1528] border border-slate-700 rounded-lg text-white focus:outline-none focus:border-[#00F0FF]"
              />
            </div>
          </div>

          {/* Quick-pick model buttons */}
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[11px] text-slate-400 mr-1">Rekomendasi model:</span>
            {currentPreset.suggestedModels.map((m) => (
              <button
                key={m.id}
                type="button"
                onClick={() => setModelInput(m.id)}
                className={`px-2 py-1 rounded-md text-[11px] font-mono border transition-colors cursor-pointer ${
                  modelInput === m.id
                    ? 'bg-[#112240] border-[#00F0FF] text-[#00F0FF]'
                    : 'bg-[#0B1528] border-slate-800 text-slate-300 hover:text-white'
                }`}
              >
                {m.label}
              </button>
            ))}
          </div>

          {/* Base URL (Editable for 9Router & Custom OpenAI-Compatible) */}
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5 flex items-center gap-1.5">
              <Globe className="w-3.5 h-3.5 text-[#00F0FF]" />
              <span>
                Endpoint Base URL (HTTPS){' '}
                {currentPreset.editableBaseUrl ? '— Dapat Diedit Sesuai Gateway Anda' : '— Resmi'}
              </span>
            </label>
            <input
              type="url"
              value={baseUrlInput}
              readOnly={!currentPreset.editableBaseUrl}
              onChange={(e) => setBaseUrlInput(e.target.value)}
              placeholder="https://api.9router.com/v1"
              className={`w-full px-3 py-2 text-xs font-mono rounded-lg border focus:outline-none ${
                currentPreset.editableBaseUrl
                  ? 'bg-[#0B1528] border-slate-700 text-white focus:border-[#00F0FF]'
                  : 'bg-[#091224] border-slate-800 text-slate-400 cursor-not-allowed'
              }`}
            />
          </div>

          {/* API Key Input */}
          <div>
            <div className="flex flex-wrap items-center justify-between gap-2 mb-1.5">
              <label className="text-xs font-medium text-slate-300 flex items-center gap-1.5">
                <KeyRound className="w-3.5 h-3.5 text-[#10B981]" />
                <span>API Key Provider ({currentPreset.name})</span>
              </label>
              <button
                type="button"
                onClick={() => openDocsFor(selectedPresetId)}
                className="text-[11px] font-medium text-[#00F0FF] hover:underline flex items-center gap-1 cursor-pointer whitespace-nowrap"
              >
                <HelpCircle className="w-3.5 h-3.5" />
                <span>Cara ambil API Key {currentPreset.shortName}?</span>
              </button>
            </div>
            <div className="relative">
              <input
                type={showKey ? 'text' : 'password'}
                value={apiKeyInput}
                onChange={(e) => setApiKeyInput(e.target.value)}
                placeholder={currentPreset.apiKeyPlaceholder}
                autoComplete="off"
                className="w-full pl-3 pr-10 py-2 text-xs font-mono bg-[#0B1528] border border-slate-700 rounded-lg text-white focus:outline-none focus:border-[#00F0FF]"
              />
              <button
                type="button"
                onClick={() => setShowKey((s) => !s)}
                aria-label={showKey ? 'Sembunyikan API Key' : 'Tampilkan API Key'}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white cursor-pointer"
              >
                {showKey ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
          </div>

          {formError && (
            <div className="p-2.5 rounded-lg bg-rose-950/60 border border-rose-800 text-xs text-rose-300 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{formError}</span>
            </div>
          )}

          {testResult && (
            <div
              className={`p-3 rounded-lg border text-xs flex items-start gap-2 ${
                testResult.ok
                  ? 'bg-emerald-950/50 border-[#10B981]/70 text-emerald-200'
                  : 'bg-rose-950/50 border-rose-700 text-rose-200'
              }`}
            >
              {testResult.ok ? (
                <CheckCircle2 className="w-4 h-4 text-[#10B981] shrink-0 mt-0.5" />
              ) : (
                <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
              )}
              <div>
                <div>{testResult.message}</div>
                {testResult.latencyMs !== undefined && (
                  <div className="text-[11px] font-mono text-emerald-400 tabular-nums mt-0.5">
                    Latensi: {testResult.latencyMs} ms
                  </div>
                )}
              </div>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-end gap-2.5 pt-2 border-t border-slate-800">
            <button
              type="button"
              onClick={() => handleTestConnection()}
              disabled={isTesting}
              className="px-3.5 py-2 rounded-lg text-xs font-semibold bg-[#0B1528] hover:bg-[#112240] border border-slate-700 text-slate-200 transition-colors flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
            >
              {isTesting ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  <span>Menguji API...</span>
                </>
              ) : (
                <>
                  <PlugZap className="w-3.5 h-3.5 text-[#00F0FF]" />
                  <span>Uji Koneksi API</span>
                </>
              )}
            </button>

            <button
              type="submit"
              className="px-4 py-2 rounded-lg text-xs font-bold bg-[#10B981] hover:bg-[#10B981]/90 text-[#060D1A] transition-colors cursor-pointer"
            >
              Simpan &amp; Aktifkan Provider
            </button>
          </div>
        </form>
      )}

      {/* Privacy & Security Assurance Footer */}
      {!compactMode && (
        <div className="p-3.5 rounded-xl bg-[#060D1A] border border-slate-800/90 flex items-center justify-between gap-4 text-xs">
          <div className="flex items-center gap-2.5 text-slate-300">
            <Lock className="w-4 h-4 text-[#00F0FF] shrink-0" />
            <span>
              Privasi Terjamin: Ekstraksi ZIP berjalan 100% di memori browser, dan API Key pribadi
              hanya tersimpan di sessionStorage tab ini (tidak pernah dicatat di server).
            </span>
          </div>
          <button
            type="button"
            onClick={() => openDocsFor('security')}
            className="font-mono text-[#10B981] hover:underline whitespace-nowrap shrink-0 cursor-pointer"
          >
            Detail Keamanan Key
          </button>
        </div>
      )}

      {/* Documentation Modal */}
      <ProviderDocsModal
        isOpen={showDocsModal}
        activeTab={docsActiveTab}
        onSelectTab={setDocsActiveTab}
        onClose={() => setShowDocsModal(false)}
        onConfigureProvider={handleConfigureFromDocs}
      />
    </div>
  );
}

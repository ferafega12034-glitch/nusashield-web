import dns from 'node:dns/promises';
import net from 'node:net';
import {
  Content,
  FunctionDeclaration,
  GenerateContentConfig,
  GenerateContentResponse,
  GoogleGenAI,
  Schema,
  ThinkingLevel,
  Type,
} from '@google/genai';
import {
  GEMINI_FALLBACK_MODELS,
  getServerGeminiClient,
  resolveGeminiModelAndThinking,
} from './gemini-server';
import { AIProviderConfig, VFSToolCallTrace } from './types';

export interface UnifiedToolDefinition {
  name: VFSToolCallTrace['toolName'];
  description: string;
  parameters: {
    type: 'object';
    properties: Record<string, { type: string; description: string }>;
    required?: string[];
  };
}

const UPSTREAM_REQUEST_TIMEOUT_MS = 45_000;
const CHAT_TOTAL_DEADLINE_MS = 48_000;

function withDeadline<T>(promise: Promise<T>, timeoutMs: number, timeoutMessage: string): Promise<T> {
  if (timeoutMs <= 0) {
    return Promise.reject(new Error(timeoutMessage));
  }
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(timeoutMessage));
    }, timeoutMs);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      }
    );
  });
}

function isModelUnavailableError(err: unknown): boolean {
  const msg = (err instanceof Error ? err.message : String(err)).toLowerCase();
  if (
    msg.includes('api_key_invalid') ||
    msg.includes('api key not valid') ||
    msg.includes('quota') ||
    msg.includes('resource_exhausted') ||
    msg.includes('429')
  ) {
    return false;
  }
  return (
    msg.includes('404') ||
    msg.includes('not_found') ||
    msg.includes('not found') ||
    msg.includes('no longer available') ||
    msg.includes('not supported') ||
    msg.includes('deprecated') ||
    msg.includes('unknown model') ||
    msg.includes('thinking')
  );
}

function formatGeminiSdkError(err: unknown): Error {
  const raw = err instanceof Error ? err.message : String(err);
  let extracted = raw;
  try {
    const parsed = JSON.parse(raw) as { error?: { code?: number; message?: string; status?: string } };
    if (parsed?.error?.message) {
      extracted = parsed.error.message;
    }
  } catch {
    const jsonStart = raw.indexOf('{');
    if (jsonStart >= 0) {
      try {
        const parsed = JSON.parse(raw.slice(jsonStart)) as { error?: { message?: string } };
        if (parsed?.error?.message) {
          extracted = parsed.error.message;
        }
      } catch {
        // Biarkan pesan asli
      }
    }
  }

  const lower = extracted.toLowerCase();
  if (lower.includes('api key not valid') || lower.includes('api_key_invalid')) {
    return new Error(
      'GEMINI_API_KEY tidak valid. Periksa kembali kunci API Google Gemini Anda di Environment Variables Vercel atau panel BYOK.'
    );
  }
  if (lower.includes('quota') || lower.includes('resource_exhausted') || lower.includes('429')) {
    return new Error(
      'Batas kuota / rate limit Google Gemini API tercapai (HTTP 429). Tunggu beberapa saat atau gunakan API Key dengan kuota lebih tinggi.'
    );
  }
  return new Error(extracted);
}

async function callGeminiWithFallback(params: {
  ai: GoogleGenAI;
  primaryModel: string;
  thinkingLevel?: ThinkingLevel;
  contents: string | Content[];
  baseConfig: Omit<GenerateContentConfig, 'thinkingConfig'>;
  deadlineAt: number;
  timeoutMessage: string;
}): Promise<{ response: GenerateContentResponse; modelUsed: string; usedFallback: boolean }> {
  const candidates = [
    params.primaryModel,
    ...GEMINI_FALLBACK_MODELS.filter((m) => m !== params.primaryModel),
  ];

  let lastError: unknown;
  for (let i = 0; i < candidates.length; i++) {
    const candidateModel = candidates[i];
    const remainingMs = params.deadlineAt - Date.now();
    if (remainingMs < 3_000) {
      throw new Error(params.timeoutMessage);
    }

    const useThinking = i === 0 && Boolean(params.thinkingLevel);
    try {
      const response = await withDeadline(
        params.ai.models.generateContent({
          model: candidateModel,
          contents: params.contents,
          config: {
            ...params.baseConfig,
            ...(useThinking && params.thinkingLevel
              ? { thinkingConfig: { thinkingLevel: params.thinkingLevel } }
              : {}),
          },
        }),
        remainingMs,
        params.timeoutMessage
      );
      return {
        response,
        modelUsed: candidateModel,
        usedFallback: i > 0,
      };
    } catch (err: unknown) {
      lastError = err;
      if (!isModelUnavailableError(err) || i === candidates.length - 1) {
        throw formatGeminiSdkError(err);
      }
    }
  }

  throw formatGeminiSdkError(lastError);
}

function isPrivateOrReservedIp(ipRaw: string): boolean {
  const ip = ipRaw.toLowerCase().trim();
  const zoneIdx = ip.indexOf('%');
  const cleanIp = zoneIdx >= 0 ? ip.slice(0, zoneIdx) : ip;

  // Handle IPv4-mapped IPv6 addresses such as ::ffff:127.0.0.1 or ::ffff:7f00:1
  if (cleanIp.startsWith('::ffff:')) {
    const mappedPart = cleanIp.slice(7);
    if (net.isIPv4(mappedPart)) {
      return isPrivateOrReservedIp(mappedPart);
    }
    const hexPair = mappedPart.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (hexPair) {
      const hi = parseInt(hexPair[1], 16);
      const lo = parseInt(hexPair[2], 16);
      const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
      return isPrivateOrReservedIp(ipv4);
    }
    return true;
  }

  if (net.isIPv4(cleanIp)) {
    const octets = cleanIp.split('.').map(Number);
    if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
      return true;
    }
    const [a, b] = octets;
    return (
      a === 0 || // 0.0.0.0/8 ("this network")
      a === 10 || // 10.0.0.0/8 (RFC1918)
      a === 127 || // 127.0.0.0/8 (loopback)
      (a === 169 && b === 254) || // 169.254.0.0/16 (link-local & cloud metadata)
      (a === 172 && b >= 16 && b <= 31) || // 172.16.0.0/12 (RFC1918)
      (a === 192 && b === 168) || // 192.168.0.0/16 (RFC1918)
      (a === 100 && b >= 64 && b <= 127) || // 100.64.0.0/10 (CGNAT)
      (a === 192 && b === 0 && octets[2] === 0) || // 192.0.0.0/24
      (a === 192 && b === 0 && octets[2] === 2) || // TEST-NET-1
      (a === 198 && (b === 18 || b === 19)) || // Benchmarking
      a >= 224 // Multicast & Reserved
    );
  }

  if (net.isIPv6(cleanIp)) {
    return (
      cleanIp === '::' ||
      cleanIp === '::1' ||
      cleanIp.startsWith('fc') ||
      cleanIp.startsWith('fd') ||
      cleanIp.startsWith('fe8') ||
      cleanIp.startsWith('fe9') ||
      cleanIp.startsWith('fea') ||
      cleanIp.startsWith('feb') ||
      cleanIp.startsWith('ff')
    );
  }

  return true;
}

/**
 * Validasi ketat & resolusi DNS URL eksternal untuk mencegah SSRF serta DNS rebinding
 * ke jaringan internal, loopback, port non-HTTPS, atau metadata cloud.
 */
export async function validateExternalHttpsUrl(rawUrl: string): Promise<string> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error(
      'Format Base URL tidak valid. Gunakan URL HTTPS yang lengkap (misal: https://api.9router.com/v1).'
    );
  }

  if (parsed.protocol !== 'https:') {
    throw new Error('Demi keamanan, Base URL provider AI kustom wajib menggunakan protokol HTTPS.');
  }

  if (parsed.username || parsed.password) {
    throw new Error('Base URL tidak boleh menyertakan kredensial user:password di dalam URL.');
  }

  if (parsed.port && parsed.port !== '443') {
    throw new Error(
      'Port kustom tidak diizinkan. Gunakan endpoint HTTPS standar pada port 443.'
    );
  }

  if (parsed.search || parsed.hash) {
    throw new Error('Base URL tidak boleh menyertakan query string atau fragment.');
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');

  const isBlockedHostname =
    !host ||
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.arpa') ||
    host.endsWith('.home.arpa') ||
    host === 'metadata.google.internal';

  if (isBlockedHostname) {
    throw new Error(
      'Base URL ditolak: hostname internal, loopback, dan endpoint metadata tidak diizinkan.'
    );
  }

  // Tolak IP literal (baik IPv4/IPv6 privat maupun IP literal langsung untuk mencegah bypass)
  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host)) {
      throw new Error(
        'Base URL ditolak: alamat IP loopback, privat, dan link-local tidak diizinkan.'
      );
    }
    throw new Error(
      'Gunakan nama domain HTTPS publik yang valid (alamat IP mentah tidak diizinkan untuk endpoint kustom).'
    );
  }

  // Resolusi DNS nyata & verifikasi seluruh IP hasil resolusi untuk memblokir DNS Rebinding (mis. nip.io)
  let resolvedAddrs: Array<{ address: string; family: number }> = [];
  try {
    resolvedAddrs = await dns.lookup(host, { all: true });
  } catch {
    throw new Error(`Domain endpoint "${host}" tidak dapat diresolusi melalui DNS.`);
  }

  if (resolvedAddrs.length === 0) {
    throw new Error(`Domain endpoint "${host}" tidak memiliki alamat IP publik yang valid.`);
  }

  for (const entry of resolvedAddrs) {
    if (isPrivateOrReservedIp(entry.address)) {
      throw new Error(
        'Base URL ditolak: domain mengarah ke alamat IP privat, loopback, atau metadata internal.'
      );
    }
  }

  return parsed.toString().replace(/\/+$/, '');
}

async function resolveOpenAICompatibleEndpoint(config: AIProviderConfig): Promise<string> {
  if (config.provider === 'openai') {
    return 'https://api.openai.com/v1/chat/completions';
  }
  if (config.provider === 'openrouter') {
    return 'https://openrouter.ai/api/v1/chat/completions';
  }
  const rawBase =
    config.baseUrl?.trim() ||
    (config.provider === '9router' ? 'https://api.9router.com/v1' : '');
  if (!rawBase) {
    throw new Error('Base URL HTTPS wajib diisi untuk provider kustom / 9Router.');
  }
  const safeBase = await validateExternalHttpsUrl(rawBase);
  if (safeBase.endsWith('/chat/completions')) {
    return safeBase;
  }
  return `${safeBase}/chat/completions`;
}

function stripThinkBlocks(text: string): string {
  return text.replace(/<think>[\s\S]*?<\/think>/gi, '').trim();
}

/**
 * Mengekstrak objek JSON valid dari respons LLM (mendukung markdown code fence dan reasoning <think>).
 */
export function parseStrictJson<T = Record<string, unknown>>(rawText: string): T {
  const trimmed = stripThinkBlocks(rawText || '');
  if (!trimmed) {
    throw new Error('Model AI mengembalikan respons kosong.');
  }

  try {
    return JSON.parse(trimmed) as T;
  } catch {
    // Cari blok ```json ... ``` atau objek JSON terluar { ... }
    const fenceMatch = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
    if (fenceMatch && fenceMatch[1]) {
      return JSON.parse(fenceMatch[1].trim()) as T;
    }

    const firstBrace = trimmed.indexOf('{');
    const lastBrace = trimmed.lastIndexOf('}');
    if (firstBrace >= 0 && lastBrace > firstBrace) {
      return JSON.parse(trimmed.slice(firstBrace, lastBrace + 1)) as T;
    }
    throw new Error('Respons model AI tidak berbentuk JSON valid.');
  }
}

function sanitizeUpstreamSnippet(rawText: string): string {
  return rawText
    .slice(0, 200)
    .replace(/<[^>]*>/g, ' ')
    .replace(/(sk-[a-zA-Z0-9_-]{8,}|AIza[0-9A-Za-z_-]{12,}|Bearer\s+[A-Za-z0-9._-]{8,})/gi, '[REDACTED]')
    .replace(/\s+/g, ' ')
    .trim();
}

function getOpenRouterReferer(): string {
  const appUrl = process.env.APP_URL?.trim();
  if (appUrl && /^https?:\/\//i.test(appUrl)) return appUrl;
  const vercelUrl = process.env.VERCEL_URL?.trim();
  if (vercelUrl) return `https://${vercelUrl}`;
  return 'https://nusashield-sast.local';
}

function shouldFallbackServerOpenRouter(status: number, currentModel: string): boolean {
  if (currentModel === 'openrouter/free') return false;
  return status === 402 || status === 404 || status === 429 || status === 502 || status === 503;
}

function buildProviderErrorMessage(providerName: string, status: number, bodyText: string): string {
  const snippet = sanitizeUpstreamSnippet(bodyText);
  if (status === 401 || status === 403) {
    return `Autentikasi ditolak oleh ${providerName} (HTTP ${status}). Pastikan API Key Anda valid dan memiliki izin model yang dipilih.`;
  }
  if (status === 402) {
    return `Saldo kredit pada ${providerName} tidak mencukupi (HTTP 402). Isi kredit akun atau gunakan model gratis seperti openrouter/free.`;
  }
  if (status === 404) {
    return `Model atau endpoint tidak ditemukan pada ${providerName} (HTTP 404). Periksa kembali Model ID dan Base URL Anda.`;
  }
  if (status === 429) {
    return `Batas kuota / rate limit tercapai pada ${providerName} (HTTP 429). Silakan coba lagi atau ganti model.`;
  }
  return `Provider ${providerName} mengembalikan error HTTP ${status}: ${snippet || 'Permintaan gagal.'}`;
}

interface NormalizedServerConfig extends AIProviderConfig {
  isServerDefault?: boolean;
}

function normalizeProviderConfig(
  providerConfig?: Partial<AIProviderConfig> | null,
  modelFallback = 'openrouter/free'
): NormalizedServerConfig {
  if (!providerConfig || !providerConfig.provider || providerConfig.provider === 'server_default') {
    const inferredMode: 'fast' | 'deep' =
      providerConfig?.thinkingMode === 'deep' ||
      providerConfig?.id === 'builtin-openrouter-deep' ||
      providerConfig?.id === 'builtin-gemini-deep' ||
      providerConfig?.id === 'builtin-gemini-pro'
        ? 'deep'
        : 'fast';

    const openRouterKey = process.env.OPENROUTER_API_KEY?.trim();
    if (openRouterKey) {
      const envOverride =
        inferredMode === 'deep'
          ? process.env.OPENROUTER_DEEP_MODEL?.trim()
          : process.env.OPENROUTER_MODEL?.trim();
      const candidateFromUi =
        providerConfig?.modelId && providerConfig.modelId.includes('/')
          ? providerConfig.modelId.trim()
          : '';
      const resolvedModel = envOverride || candidateFromUi || 'openrouter/free';

      return {
        id: String(providerConfig?.id || 'builtin-openrouter-fast'),
        label:
          inferredMode === 'deep'
            ? 'OpenRouter Mendalam (Gratis)'
            : 'OpenRouter Cepat (Gratis)',
        provider: 'openrouter',
        modelId: resolvedModel,
        apiKey: openRouterKey,
        thinkingMode: inferredMode,
        isServerDefault: true,
      };
    }

    // Fallback khusus sandbox preview lokal bila OPENROUTER_API_KEY belum diisi tetapi GEMINI_API_KEY tersedia
    if (!process.env.VERCEL && process.env.GEMINI_API_KEY?.trim()) {
      return {
        id: String(providerConfig?.id || 'builtin-gemini-fast'),
        label: 'Bawaan Server (Gemini Preview)',
        provider: 'server_default',
        modelId: providerConfig?.modelId || modelFallback,
        thinkingMode: inferredMode,
        isServerDefault: true,
      };
    }

    throw new Error(
      'OPENROUTER_API_KEY belum diatur di Environment Variables server (Vercel / .env). Tambahkan OPENROUTER_API_KEY di Vercel Project Settings -> Environment Variables lalu Redeploy, atau pilih API Key Pribadi (BYOK).'
    );
  }

  const allowedProviders = new Set([
    'server_default',
    'gemini_byok',
    'anthropic',
    'openai',
    'openrouter',
    '9router',
    'custom_openai',
  ]);
  const provider = allowedProviders.has(providerConfig.provider)
    ? providerConfig.provider
    : 'server_default';

  return {
    id: String(providerConfig.id || 'custom'),
    label: String(providerConfig.label || provider),
    provider,
    modelId: String(providerConfig.modelId || modelFallback).trim(),
    apiKey: typeof providerConfig.apiKey === 'string' ? providerConfig.apiKey.trim() : '',
    baseUrl: typeof providerConfig.baseUrl === 'string' ? providerConfig.baseUrl.trim() : '',
  };
}

/**
 * Memanggil model AI (Server Gemini, Gemini BYOK, Claude, OpenAI, OpenRouter, 9Router, Custom)
 * untuk menghasilkan output JSON terstruktur.
 */
export async function generateUnifiedJson<T = Record<string, unknown>>(params: {
  providerConfig?: Partial<AIProviderConfig> | null;
  modelFallback?: string;
  prompt: string;
  systemInstruction?: string;
  geminiResponseSchema?: Schema;
  jsonShapeHint: string;
}): Promise<{ data: T; providerUsed: string }> {
  const config = normalizeProviderConfig(params.providerConfig, params.modelFallback);

  // 1. Server Default Gemini atau Gemini BYOK
  if (config.provider === 'server_default' || config.provider === 'gemini_byok') {
    let ai: GoogleGenAI;
    let targetModel: string;
    let useThinking = false;
    let thinkingLevel;
    let resolvedModeLabel = '';

    if (config.provider === 'gemini_byok') {
      if (!config.apiKey) {
        throw new Error('API Key Google Gemini pribadi belum diisi.');
      }
      ai = new GoogleGenAI({
        apiKey: config.apiKey,
        httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
      });
      targetModel =
        config.modelId || (process.env.VERCEL ? 'gemini-3.8-flash' : 'gemini-4-hydrogen');
    } else {
      ai = getServerGeminiClient();
      const resolved = resolveGeminiModelAndThinking(config.modelId, config.thinkingMode);
      targetModel = resolved.model;
      thinkingLevel = resolved.thinkingLevel;
      resolvedModeLabel = resolved.modeLabel;
      useThinking = Boolean(thinkingLevel);
    }

    const callResult = await callGeminiWithFallback({
      ai,
      primaryModel: targetModel,
      thinkingLevel: useThinking ? thinkingLevel : undefined,
      contents: params.prompt,
      baseConfig: {
        ...(params.systemInstruction ? { systemInstruction: params.systemInstruction } : {}),
        responseMimeType: 'application/json',
        ...(params.geminiResponseSchema ? { responseSchema: params.geminiResponseSchema } : {}),
      },
      deadlineAt: Date.now() + UPSTREAM_REQUEST_TIMEOUT_MS,
      timeoutMessage:
        'Permintaan ke Google Gemini melebihi batas waktu server (45 detik). Coba gunakan mode Cepat atau ulangi kembali.',
    });

    targetModel = callResult.modelUsed;
    if (callResult.usedFallback) {
      resolvedModeLabel = 'Fallback Public Model';
    }

    const parsed = parseStrictJson<T>(callResult.response.text ?? '{}');
    return {
      data: parsed,
      providerUsed:
        config.provider === 'gemini_byok'
          ? `Gemini BYOK (${targetModel})`
          : `Gemini Server Gratis (${targetModel} · ${resolvedModeLabel})`,
    };
  }

  // Validasi API Key untuk semua provider eksternal
  if (!config.apiKey) {
    throw new Error(`API Key untuk provider "${config.label}" wajib diisi sebelum menjalankan analisis.`);
  }

  const strictJsonSystem = [
    params.systemInstruction ||
      'Anda adalah Principal Application Security & Zero-Day Auditor pada platform NusaShield AI-SAST.',
    'ATURAN OUTPUT WAJIB: Kembalikan HANYA objek JSON murni yang valid tanpa teks pembuka, tanpa penjelasan di luar JSON, dan tanpa blok markdown.',
    `Struktur JSON yang wajib dipatuhi:\n${params.jsonShapeHint}`,
  ].join('\n\n');

  // 2. Anthropic Claude Messages API
  if (config.provider === 'anthropic') {
    const res = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(UPSTREAM_REQUEST_TIMEOUT_MS),
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': config.apiKey,
        'anthropic-version': '2023-06-01',
      },
      body: JSON.stringify({
        model: config.modelId || 'claude-3-7-sonnet-latest',
        max_tokens: 4096,
        system: strictJsonSystem,
        messages: [{ role: 'user', content: params.prompt }],
      }),
    });

    if (!res.ok) {
      const errText = await res.text();
      throw new Error(buildProviderErrorMessage('Anthropic Claude', res.status, errText));
    }

    const payload = await res.json();
    const textBlocks = Array.isArray(payload.content)
      ? payload.content
          .filter((b: { type?: string; text?: string }) => b.type === 'text' && b.text)
          .map((b: { text: string }) => b.text)
          .join('\n')
      : '';

    return {
      data: parseStrictJson<T>(textBlocks),
      providerUsed: `Anthropic Claude (${config.modelId})`,
    };
  }

  // 3. OpenAI / OpenRouter / 9Router / Custom OpenAI-Compatible
  const endpoint = await resolveOpenAICompatibleEndpoint(config);
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${config.apiKey}`,
  };

  if (config.provider === 'openrouter') {
    headers['HTTP-Referer'] = getOpenRouterReferer();
    headers['X-Title'] = 'NusaShield AI-SAST';
  }

  let activeModel = config.modelId;
  const buildReqBody = (modelName: string) => {
    const body: Record<string, unknown> = {
      model: modelName,
      messages: [
        { role: 'system', content: strictJsonSystem },
        { role: 'user', content: params.prompt },
      ],
    };
    if (config.provider === 'openai' && /^gpt-/i.test(modelName)) {
      body.response_format = { type: 'json_object' };
    }
    return body;
  };

  let res = await fetch(endpoint, {
    method: 'POST',
    redirect: 'error',
    signal: AbortSignal.timeout(UPSTREAM_REQUEST_TIMEOUT_MS),
    headers,
    body: JSON.stringify(buildReqBody(activeModel)),
  });

  if (
    !res.ok &&
    config.isServerDefault &&
    config.provider === 'openrouter' &&
    shouldFallbackServerOpenRouter(res.status, activeModel)
  ) {
    activeModel = 'openrouter/free';
    res = await fetch(endpoint, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(UPSTREAM_REQUEST_TIMEOUT_MS),
      headers,
      body: JSON.stringify(buildReqBody(activeModel)),
    });
  }

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(buildProviderErrorMessage(config.label || config.provider, res.status, errText));
  }

  const payload = await res.json();
  const contentText = payload?.choices?.[0]?.message?.content || '';

  return {
    data: parseStrictJson<T>(contentText),
    providerUsed: `${config.label || config.provider} (${activeModel})`,
  };
}

function toGeminiFunctionDeclarations(defs: UnifiedToolDefinition[]): FunctionDeclaration[] {
  return defs.map((d) => ({
    name: d.name,
    description: d.description,
    parameters: {
      type: Type.OBJECT,
      properties: Object.fromEntries(
        Object.entries(d.parameters.properties).map(([k, v]) => [
          k,
          { type: Type.STRING, description: v.description },
        ])
      ),
      ...(d.parameters.required ? { required: d.parameters.required } : {}),
    },
  }));
}

/**
 * Menjalankan AI Security Copilot Chat dengan dukungan Multi-Turn Function Calling (VFS Tools)
 * di seluruh provider: Gemini Server, Gemini BYOK, Claude, OpenAI, OpenRouter, 9Router, Custom.
 */
export async function generateUnifiedChatWithTools(params: {
  providerConfig?: Partial<AIProviderConfig> | null;
  modelFallback?: string;
  systemInstruction: string;
  userMessage: string;
  toolDefinitions: UnifiedToolDefinition[];
  executeTool: (
    name: string,
    args: Record<string, unknown>
  ) => { output: string; summary: string };
}): Promise<{ reply: string; toolCalls: VFSToolCallTrace[]; providerUsed: string }> {
  const config = normalizeProviderConfig(params.providerConfig, params.modelFallback);
  const toolTraces: VFSToolCallTrace[] = [];

  // 1. Gemini (Server Default atau BYOK)
  if (config.provider === 'server_default' || config.provider === 'gemini_byok') {
    let ai: GoogleGenAI;
    let targetModel: string;
    let useThinking = false;
    let thinkingLevel;
    let resolvedModeLabel = '';

    if (config.provider === 'gemini_byok') {
      if (!config.apiKey) throw new Error('API Key Google Gemini pribadi belum diisi.');
      ai = new GoogleGenAI({
        apiKey: config.apiKey,
        httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
      });
      targetModel =
        config.modelId || (process.env.VERCEL ? 'gemini-3.8-flash' : 'gemini-4-hydrogen');
    } else {
      ai = getServerGeminiClient();
      const resolved = resolveGeminiModelAndThinking(config.modelId, config.thinkingMode);
      targetModel = resolved.model;
      thinkingLevel = resolved.thinkingLevel;
      resolvedModeLabel = resolved.modeLabel;
      useThinking = Boolean(thinkingLevel);
    }

    const tools = [{ functionDeclarations: toGeminiFunctionDeclarations(params.toolDefinitions) }];
    const contents: Content[] = [{ role: 'user', parts: [{ text: params.userMessage }] }];
    const deadlineAt = Date.now() + CHAT_TOTAL_DEADLINE_MS;

    const firstCall = await callGeminiWithFallback({
      ai,
      primaryModel: targetModel,
      thinkingLevel: useThinking ? thinkingLevel : undefined,
      contents,
      baseConfig: {
        systemInstruction: params.systemInstruction,
        tools,
      },
      deadlineAt,
      timeoutMessage:
        'AI Copilot melewati batas waktu respons server. Gunakan mode Cepat atau ulangi pertanyaan Anda.',
    });

    targetModel = firstCall.modelUsed;
    if (firstCall.usedFallback) {
      resolvedModeLabel = 'Fallback Public Model';
      useThinking = false;
    }

    let currentResponse = firstCall.response;

    let loopCount = 0;
    while (
      currentResponse.functionCalls &&
      currentResponse.functionCalls.length > 0 &&
      loopCount < 3 &&
      Date.now() < deadlineAt - 4_000
    ) {
      loopCount++;
      const modelTurnContent = currentResponse.candidates?.[0]?.content;
      if (modelTurnContent) contents.push(modelTurnContent);

      const responseParts = currentResponse.functionCalls.map((fc) => {
        const fnName = fc.name || 'listFiles';
        const fnArgs = (fc.args || {}) as Record<string, unknown>;
        const execResult = params.executeTool(fnName, fnArgs);

        toolTraces.push({
          toolName: fnName as VFSToolCallTrace['toolName'],
          args: Object.fromEntries(
            Object.entries(fnArgs).map(([k, v]) => [k, String(v ?? '')])
          ),
          resultSummary: execResult.summary,
        });

        return {
          functionResponse: {
            id: fc.id,
            name: fnName,
            response: { result: execResult.output },
          },
        };
      });

      contents.push({ role: 'user', parts: responseParts });

      const nextCall = await callGeminiWithFallback({
        ai,
        primaryModel: targetModel,
        thinkingLevel: useThinking ? thinkingLevel : undefined,
        contents,
        baseConfig: {
          systemInstruction: params.systemInstruction,
          tools,
        },
        deadlineAt,
        timeoutMessage: 'AI Copilot melewati batas waktu saat memproses hasil fungsi VFS.',
      });
      targetModel = nextCall.modelUsed;
      currentResponse = nextCall.response;
    }

    return {
      reply:
        currentResponse.text ||
        'Analisis VFS selesai dilakukan. Silakan lihat bukti pemanggilan fungsi di atas.',
      toolCalls: toolTraces,
      providerUsed:
        config.provider === 'gemini_byok'
          ? `Gemini BYOK (${targetModel})`
          : `Gemini Server Gratis (${targetModel} · ${resolvedModeLabel})`,
    };
  }

  if (!config.apiKey) {
    throw new Error(`API Key untuk provider "${config.label}" wajib diisi.`);
  }

  // 2. Anthropic Claude Native Tool Use Loop
  if (config.provider === 'anthropic') {
    const anthropicTools = params.toolDefinitions.map((d) => ({
      name: d.name,
      description: d.description,
      input_schema: d.parameters,
    }));

    const messages: Array<{ role: 'user' | 'assistant'; content: unknown }> = [
      { role: 'user', content: params.userMessage },
    ];

    let finalReply = '';
    for (let turn = 0; turn < 5; turn++) {
      const res = await fetch('https://api.anthropic.com/v1/messages', {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout(UPSTREAM_REQUEST_TIMEOUT_MS),
        headers: {
          'Content-Type': 'application/json',
          'x-api-key': config.apiKey,
          'anthropic-version': '2023-06-01',
        },
        body: JSON.stringify({
          model: config.modelId || 'claude-3-7-sonnet-latest',
          max_tokens: 4096,
          system: params.systemInstruction,
          tools: anthropicTools,
          messages,
        }),
      });

      if (!res.ok) {
        const errText = await res.text();
        throw new Error(buildProviderErrorMessage('Anthropic Claude', res.status, errText));
      }

      const payload = await res.json();
      const blocks: Array<{
        type: string;
        text?: string;
        id?: string;
        name?: string;
        input?: Record<string, unknown>;
      }> = Array.isArray(payload.content) ? payload.content : [];

      const toolUseBlocks = blocks.filter((b) => b.type === 'tool_use');
      const textParts = blocks
        .filter((b) => b.type === 'text' && b.text)
        .map((b) => b.text as string);

      if (toolUseBlocks.length === 0) {
        finalReply = textParts.join('\n').trim();
        break;
      }

      messages.push({ role: 'assistant', content: blocks });
      const toolResultBlocks = toolUseBlocks.map((tb) => {
        const fnName = tb.name || 'listFiles';
        const fnArgs = tb.input || {};
        const execResult = params.executeTool(fnName, fnArgs);
        toolTraces.push({
          toolName: fnName as VFSToolCallTrace['toolName'],
          args: Object.fromEntries(
            Object.entries(fnArgs).map(([k, v]) => [k, String(v ?? '')])
          ),
          resultSummary: execResult.summary,
        });
        return {
          type: 'tool_result',
          tool_use_id: tb.id,
          content: execResult.output,
        };
      });
      messages.push({ role: 'user', content: toolResultBlocks });
    }

    return {
      reply: finalReply || 'Analisis VFS selesai oleh Anthropic Claude.',
      toolCalls: toolTraces,
      providerUsed: `Anthropic Claude (${config.modelId})`,
    };
  }

  // 3. OpenAI / OpenRouter / 9Router / Custom OpenAI-Compatible Tool Calling Loop
  const endpoint = await resolveOpenAICompatibleEndpoint(config);
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${config.apiKey}`,
  };
  if (config.provider === 'openrouter') {
    headers['HTTP-Referer'] = getOpenRouterReferer();
    headers['X-Title'] = 'NusaShield AI-SAST';
  }

  const openAiTools = params.toolDefinitions.map((d) => ({
    type: 'function',
    function: {
      name: d.name,
      description: d.description,
      parameters: d.parameters,
    },
  }));

  const messages: Array<Record<string, unknown>> = [
    { role: 'system', content: params.systemInstruction },
    { role: 'user', content: params.userMessage },
  ];

  let activeModel = config.modelId;
  const deadlineAt = Date.now() + CHAT_TOTAL_DEADLINE_MS;
  const remainingTimeout = () =>
    Math.min(UPSTREAM_REQUEST_TIMEOUT_MS, Math.max(5_000, deadlineAt - Date.now()));

  let finalReply = '';
  for (let turn = 0; turn < 4; turn++) {
    if (Date.now() >= deadlineAt - 2_000) {
      throw new Error(
        'AI Copilot melewati batas waktu respons server. Gunakan mode Cepat atau ulangi pertanyaan Anda.'
      );
    }

    let res = await fetch(endpoint, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(remainingTimeout()),
      headers,
      body: JSON.stringify({
        model: activeModel,
        messages,
        tools: openAiTools,
        tool_choice: 'auto',
      }),
    });

    if (
      !res.ok &&
      turn === 0 &&
      config.isServerDefault &&
      config.provider === 'openrouter' &&
      shouldFallbackServerOpenRouter(res.status, activeModel)
    ) {
      activeModel = 'openrouter/free';
      res = await fetch(endpoint, {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout(remainingTimeout()),
        headers,
        body: JSON.stringify({
          model: activeModel,
          messages,
          tools: openAiTools,
          tool_choice: 'auto',
        }),
      });
    }

    // Jika router/model tertentu tidak mendukung parameter `tools`, coba fallback tanpa tools dengan konteks VFS
    if (!res.ok && turn === 0 && (res.status === 400 || res.status === 404)) {
      const vfsFilesList = params.executeTool('listFiles', {});
      toolTraces.push({
        toolName: 'listFiles',
        args: {},
        resultSummary: vfsFilesList.summary,
      });
      const vfsOverview = params.executeTool('analyzeBusinessLogic', { targetPath: 'ALL' });
      toolTraces.push({
        toolName: 'analyzeBusinessLogic',
        args: { targetPath: 'ALL' },
        resultSummary: vfsOverview.summary,
      });

      const fallbackRes = await fetch(endpoint, {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout(remainingTimeout()),
        headers,
        body: JSON.stringify({
          model: activeModel,
          messages: [
            { role: 'system', content: params.systemInstruction },
            {
              role: 'user',
              content: `${params.userMessage}\n\n[DAFTAR FILE VFS]:\n${vfsFilesList.output}\n\n[KODE SUMBER VFS UNTUK ANALISIS]:\n${vfsOverview.output.slice(0, 18000)}`,
            },
          ],
        }),
      });
      if (!fallbackRes.ok) {
        const errText = await fallbackRes.text();
        throw new Error(
          buildProviderErrorMessage(config.label || config.provider, fallbackRes.status, errText)
        );
      }
      const fallbackData = await fallbackRes.json();
      finalReply = String(fallbackData?.choices?.[0]?.message?.content || '').trim();
      break;
    }

    if (!res.ok) {
      const errText = await res.text();
      throw new Error(
        buildProviderErrorMessage(config.label || config.provider, res.status, errText)
      );
    }

    const payload = await res.json();
    const assistantMsg = payload?.choices?.[0]?.message;
    const toolCalls = Array.isArray(assistantMsg?.tool_calls) ? assistantMsg.tool_calls : [];

    if (toolCalls.length === 0) {
      finalReply = String(assistantMsg?.content || '').trim();
      break;
    }

    messages.push(assistantMsg);

    for (const tc of toolCalls) {
      const fnName = String(tc?.function?.name || 'listFiles');
      let fnArgs: Record<string, unknown> = {};
      try {
        fnArgs = tc?.function?.arguments ? JSON.parse(tc.function.arguments) : {};
      } catch {
        fnArgs = {};
      }
      const execResult = params.executeTool(fnName, fnArgs);
      toolTraces.push({
        toolName: fnName as VFSToolCallTrace['toolName'],
        args: Object.fromEntries(
          Object.entries(fnArgs).map(([k, v]) => [k, String(v ?? '')])
        ),
        resultSummary: execResult.summary,
      });
      messages.push({
        role: 'tool',
        tool_call_id: tc.id,
        content: execResult.output,
      });
    }
  }

  const cleanReply = stripThinkBlocks(finalReply);
  return {
    reply: cleanReply || 'Analisis selesai dijalankan oleh provider OpenRouter / AI Anda.',
    toolCalls: toolTraces,
    providerUsed: `${config.label || config.provider} (${activeModel})`,
  };
}

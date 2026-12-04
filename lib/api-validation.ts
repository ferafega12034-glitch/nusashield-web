import { NextRequest } from 'next/server';
import { AIProviderConfig, AuditFinding, VirtualFile } from './types';

export const MAX_API_JSON_BODY_BYTES = 2 * 1024 * 1024; // 2 MB
export const MAX_VFS_FILES = 80;
export const MAX_SINGLE_FILE_CHARS = 80_000;
export const MAX_TOTAL_VFS_CHARS = 900_000;
export const MAX_FINDINGS_INPUT = 120;
export const MAX_CHAT_MESSAGE_CHARS = 4_000;

export class ApiInputValidationError extends Error {
  status: number;
  constructor(message: string, status = 400) {
    super(message);
    this.name = 'ApiInputValidationError';
    this.status = status;
  }
}

/**
 * Safely parses JSON request bodies with a hard byte-size limit to prevent memory DoS.
 */
export async function safeParseJsonBody<T = Record<string, unknown>>(
  req: NextRequest,
  maxBytes = MAX_API_JSON_BODY_BYTES
): Promise<T> {
  const contentLengthHeader = req.headers.get('content-length');
  if (contentLengthHeader) {
    const declaredLen = Number(contentLengthHeader);
    if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
      throw new ApiInputValidationError(
        `Ukuran payload permintaan melebihi batas aman (${Math.round(maxBytes / 1024)} KB).`,
        413
      );
    }
  }

  let rawText = '';
  try {
    rawText = await req.text();
  } catch {
    throw new ApiInputValidationError('Gagal membaca body permintaan JSON.', 400);
  }

  const byteLen = new TextEncoder().encode(rawText).byteLength;
  if (byteLen > maxBytes) {
    throw new ApiInputValidationError(
      `Ukuran payload permintaan melebihi batas aman (${Math.round(maxBytes / 1024)} KB).`,
      413
    );
  }

  if (!rawText.trim()) {
    throw new ApiInputValidationError('Body permintaan JSON tidak boleh kosong.', 400);
  }

  try {
    const parsed = JSON.parse(rawText);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new ApiInputValidationError('Payload JSON harus berupa objek valid.', 400);
    }
    return parsed as T;
  } catch (err) {
    if (err instanceof ApiInputValidationError) throw err;
    throw new ApiInputValidationError('Format JSON tidak valid.', 400);
  }
}

export function sanitizeShortString(value: unknown, maxLen: number, fallback = ''): string {
  if (typeof value !== 'string') return fallback;
  return value.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '').trim().slice(0, maxLen);
}

export function sanitizeVfsPath(rawPath: unknown): string {
  if (typeof rawPath !== 'string') return '';
  const cleaned = rawPath
    .replace(/\\/g, '/')
    .replace(/[\x00-\x1F\x7F]/g, '')
    .trim();
  if (!cleaned || cleaned.length > 300) return '';
  if (cleaned.startsWith('/') || /^[a-zA-Z]:/.test(cleaned)) return '';

  const segments = cleaned.split('/').filter(Boolean);
  if (segments.length === 0) return '';
  if (segments.some((s) => s === '.' || s === '..' || s.toLowerCase().includes('%2e%2e'))) {
    return '';
  }
  return segments.join('/');
}

export function sanitizeVirtualFiles(rawFiles: unknown): VirtualFile[] {
  if (!Array.isArray(rawFiles)) return [];

  const sanitized: VirtualFile[] = [];
  let totalChars = 0;

  for (const item of rawFiles) {
    if (sanitized.length >= MAX_VFS_FILES) break;
    if (!item || typeof item !== 'object') continue;

    const record = item as Record<string, unknown>;
    const safePath = sanitizeVfsPath(record.path);
    if (!safePath) continue;
    if (typeof record.content !== 'string') continue;

    const remainingBudget = MAX_TOTAL_VFS_CHARS - totalChars;
    if (remainingBudget <= 0) break;

    const truncatedContent = record.content.slice(
      0,
      Math.min(MAX_SINGLE_FILE_CHARS, remainingBudget)
    );
    totalChars += truncatedContent.length;

    const parts = safePath.split('/');
    const name = parts[parts.length - 1] || safePath;
    const lines = truncatedContent.split('\n').length;

    sanitized.push({
      path: safePath,
      name,
      language: sanitizeShortString(record.language, 32, 'plaintext') || 'plaintext',
      content: truncatedContent,
      size: new TextEncoder().encode(truncatedContent).byteLength,
      lines,
    });
  }

  return sanitized;
}

export function sanitizeFindingsInput<T extends Partial<AuditFinding>>(rawFindings: unknown): T[] {
  if (!Array.isArray(rawFindings)) return [];

  const result: T[] = [];
  for (const item of rawFindings) {
    if (result.length >= MAX_FINDINGS_INPUT) break;
    if (!item || typeof item !== 'object') continue;
    const rec = item as Record<string, unknown>;

    const safeLineStart =
      typeof rec.lineStart === 'number' && Number.isFinite(rec.lineStart) && rec.lineStart >= 1
        ? Math.min(100_000, Math.floor(rec.lineStart))
        : 1;
    const safeLineEnd =
      typeof rec.lineEnd === 'number' && Number.isFinite(rec.lineEnd) && rec.lineEnd >= safeLineStart
        ? Math.min(100_000, Math.floor(rec.lineEnd))
        : safeLineStart;
    const safeCvss =
      typeof rec.cvssScore === 'number' && Number.isFinite(rec.cvssScore)
        ? Math.min(10, Math.max(0, rec.cvssScore))
        : 5.0;

    result.push({
      ...rec,
      id: sanitizeShortString(rec.id, 64, `ITEM-${result.length + 1}`),
      title: sanitizeShortString(rec.title, 240, 'Temuan Keamanan'),
      cwe: sanitizeShortString(rec.cwe, 32, 'CWE-Other'),
      owasp: sanitizeShortString(rec.owasp, 120, 'OWASP Top 10'),
      filePath: sanitizeVfsPath(rec.filePath) || sanitizeShortString(rec.filePath, 240, 'unknown'),
      lineStart: safeLineStart,
      lineEnd: safeLineEnd,
      cvssScore: safeCvss,
      vulnerableCode: sanitizeShortString(rec.vulnerableCode, 4000, ''),
      baselinePatch: sanitizeShortString(rec.baselinePatch, 4000, ''),
      securePatch: sanitizeShortString(rec.securePatch, 4000, ''),
      description: sanitizeShortString(rec.description, 2000, ''),
      exploitationImpact: sanitizeShortString(rec.exploitationImpact, 2000, ''),
      remediationSteps: sanitizeShortString(rec.remediationSteps, 2000, ''),
    } as unknown as T);
  }

  return result;
}

export function sanitizeProviderConfigInput(
  rawConfig: unknown
): Partial<AIProviderConfig> | undefined {
  if (!rawConfig || typeof rawConfig !== 'object' || Array.isArray(rawConfig)) {
    return undefined;
  }
  const rec = rawConfig as Record<string, unknown>;

  return {
    id: sanitizeShortString(rec.id, 80, 'builtin-openrouter-fast'),
    label: sanitizeShortString(rec.label, 100, ''),
    provider: sanitizeShortString(rec.provider, 32, 'server_default') as AIProviderConfig['provider'],
    modelId: sanitizeShortString(rec.modelId, 160, ''),
    apiKey: typeof rec.apiKey === 'string' ? rec.apiKey.trim().slice(0, 512) : undefined,
    baseUrl: typeof rec.baseUrl === 'string' ? rec.baseUrl.trim().slice(0, 512) : undefined,
    thinkingMode: rec.thinkingMode === 'deep' ? 'deep' : 'fast',
  };
}

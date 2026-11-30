import { GoogleGenAI, ThinkingLevel } from '@google/genai';

export function getServerGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    throw new Error(
      'GEMINI_API_KEY belum diatur di Environment Variables server (Vercel / AI Studio). Tambahkan GEMINI_API_KEY atau pilih provider API Key Pribadi (BYOK).'
    );
  }

  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

export const GEMINI_FALLBACK_MODELS = [
  'gemini-3.8-flash',
  'gemini-3.1-flash-lite',
  'gemini-4-hydrogen',
  'gemini-2.5-flash',
] as const;

/**
 * Memetakan pilihan AI bawaan server ke model aktif:
 * - Di sandbox AI Studio: 'gemini-4-hydrogen' dengan ThinkingLevel.LOW ('fast') atau ThinkingLevel.XHIGH ('deep')
 * - Di Vercel (produksi eksternal): 'gemini-3.8-flash' (model publik aktif terbaru pengganti gemini-2.5-flash)
 */
export function resolveGeminiModelAndThinking(
  requestedModel?: string,
  thinkingMode?: 'fast' | 'deep'
): {
  model: string;
  thinkingLevel?: ThinkingLevel;
  modeLabel: string;
} {
  const isDeepMode =
    thinkingMode === 'deep' ||
    requestedModel === 'gemini-2.5-pro' ||
    requestedModel === 'gemini-4-hydrogen-deep';

  if (process.env.VERCEL) {
    return {
      model: 'gemini-3.8-flash',
      thinkingLevel: undefined,
      modeLabel: isDeepMode ? 'Vercel · Mendalam' : 'Vercel · Cepat',
    };
  }

  if (isDeepMode) {
    return {
      model: 'gemini-4-hydrogen',
      thinkingLevel: ThinkingLevel.XHIGH,
      modeLabel: 'Mode Mendalam · XHIGH',
    };
  }

  return {
    model: 'gemini-4-hydrogen',
    thinkingLevel: ThinkingLevel.LOW,
    modeLabel: 'Mode Cepat · LOW',
  };
}

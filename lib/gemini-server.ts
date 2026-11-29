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

/**
 * Memetakan pilihan AI bawaan server ke model gratis aktif ('gemini-4-hydrogen')
 * dengan dua mode penalaran:
 * - 'fast'  -> ThinkingLevel.LOW   (pemindaian & respons cepat, latensi rendah)
 * - 'deep'  -> ThinkingLevel.XHIGH (model gratis yang sama dengan penalaran maksimal untuk audit mendalam)
 */
export function resolveGeminiModelAndThinking(
  requestedModel?: string,
  thinkingMode?: 'fast' | 'deep'
): {
  model: string;
  thinkingLevel: ThinkingLevel;
  modeLabel: string;
} {
  const isDeepMode =
    thinkingMode === 'deep' ||
    requestedModel === 'gemini-2.5-pro' ||
    requestedModel === 'gemini-4-hydrogen-deep';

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

import { NextRequest, NextResponse } from 'next/server';
import { Type } from '@google/genai';
import { generateUnifiedJson } from '@/lib/ai-provider-server';
import {
  ApiInputValidationError,
  safeParseJsonBody,
  sanitizeProviderConfigInput,
  sanitizeShortString,
} from '@/lib/api-validation';

export const runtime = 'nodejs';
export const maxDuration = 60;

export async function POST(req: NextRequest) {
  const startedAt = Date.now();
  try {
    const body = await safeParseJsonBody<{ providerConfig?: unknown }>(req, 32 * 1024);
    const providerConfig = sanitizeProviderConfigInput(body.providerConfig);

    const { data, providerUsed } = await generateUnifiedJson<{
      status: string;
      message: string;
    }>({
      providerConfig,
      modelFallback: providerConfig?.modelId || 'gemini-4-hydrogen',
      prompt:
        'Lakukan verifikasi koneksi singkat untuk NusaShield AI-SAST. Jawab dalam format JSON dengan field status="ok" dan message singkat dalam Bahasa Indonesia yang menyebutkan kesiapan audit keamanan kode.',
      jsonShapeHint: '{ "status": "ok", "message": "Siap menjalankan audit SAST." }',
      geminiResponseSchema: {
        type: Type.OBJECT,
        properties: {
          status: { type: Type.STRING },
          message: { type: Type.STRING },
        },
        required: ['status', 'message'],
      },
    });

    const latencyMs = Date.now() - startedAt;

    return NextResponse.json({
      ok: true,
      providerUsed,
      latencyMs,
      message:
        sanitizeShortString(data.message, 300) ||
        'Koneksi berhasil diverifikasi dan siap digunakan untuk audit SAST.',
    });
  } catch (error: unknown) {
    if (error instanceof ApiInputValidationError) {
      return NextResponse.json({ ok: false, error: error.message }, { status: error.status });
    }
    const rawMsg =
      error instanceof Error ? error.message : 'Gagal terhubung ke provider AI yang dipilih.';
    return NextResponse.json(
      { ok: false, error: sanitizeShortString(rawMsg, 350, 'Gagal terhubung ke provider AI.') },
      { status: 400 }
    );
  }
}

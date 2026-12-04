import { clsx, type ClassValue } from "clsx"
import { twMerge } from "tailwind-merge"

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

export async function parseApiJsonResponse<T = Record<string, unknown>>(
  response: Response,
  fallbackErrorMessage = "Permintaan ke server gagal diproses."
): Promise<T> {
  const rawText = await response.text()
  let parsed: T | null = null

  try {
    parsed = rawText ? (JSON.parse(rawText) as T) : ({} as T)
  } catch {
    const normalized = rawText.trim()
    const lower = normalized.toLowerCase()

    if (
      response.status === 504 ||
      lower.includes("timeout") ||
      lower.includes("timed out") ||
      lower.includes("an error occurred")
    ) {
      throw new Error(
        `Server mengalami timeout atau gangguan runtime (HTTP ${response.status || 504}) sebelum mengembalikan JSON. Pastikan OPENROUTER_API_KEY sudah diisi di Environment Variables Vercel, gunakan mode Cepat atau API Key Pribadi (BYOK), dan periksa batas durasi fungsi serverless Vercel.`
      )
    }

    if (
      response.status === 413 ||
      lower.includes("entity too large") ||
      lower.includes("payload too large")
    ) {
      throw new Error(
        "Ukuran kode sumber proyek melebihi batas payload serverless (HTTP 413). Kurangi jumlah file ZIP atau pilih file inti saja."
      )
    }

    const snippet = normalized
      .replace(/<[^>]*>/g, " ")
      .replace(/\s+/g, " ")
      .trim()
      .slice(0, 140)
    throw new Error(
      `${fallbackErrorMessage} (HTTP ${response.status}${snippet ? `: ${snippet}` : ""})`
    )
  }

  if (!response.ok) {
    const errField =
      parsed && typeof parsed === "object" && "error" in parsed
        ? String((parsed as { error?: unknown }).error || "")
        : ""
    throw new Error(errField || `${fallbackErrorMessage} (HTTP ${response.status})`)
  }

  return parsed
}

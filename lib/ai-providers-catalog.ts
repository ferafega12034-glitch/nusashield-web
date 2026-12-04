import { AIProviderConfig, AIProviderId } from './types';

export interface ProviderPresetMeta {
  id: AIProviderId;
  name: string;
  shortName: string;
  description: string;
  defaultBaseUrl: string;
  editableBaseUrl: boolean;
  apiKeyPlaceholder: string;
  suggestedModels: Array<{ id: string; label: string }>;
}

export const BUILTIN_SERVER_PROVIDERS: AIProviderConfig[] = [
  {
    id: 'builtin-openrouter-fast',
    label: 'OpenRouter Cepat (Gratis)',
    provider: 'server_default',
    modelId: 'openrouter/free',
    thinkingMode: 'fast',
  },
  {
    id: 'builtin-openrouter-deep',
    label: 'OpenRouter Mendalam (Gratis)',
    provider: 'server_default',
    modelId: 'openrouter/free',
    thinkingMode: 'deep',
  },
];

export const EXTERNAL_PROVIDER_PRESETS: ProviderPresetMeta[] = [
  {
    id: 'anthropic',
    name: 'Anthropic Claude',
    shortName: 'Claude',
    description: 'Sangat kuat untuk analisis kode mendalam, audit logic flaws, dan penulisan secure patch.',
    defaultBaseUrl: 'https://api.anthropic.com/v1',
    editableBaseUrl: false,
    apiKeyPlaceholder: 'sk-ant-api03-...',
    suggestedModels: [
      { id: 'claude-sonnet-4-20250514', label: 'Claude Sonnet 4' },
      { id: 'claude-3-7-sonnet-latest', label: 'Claude 3.7 Sonnet' },
      { id: 'claude-3-5-sonnet-latest', label: 'Claude 3.5 Sonnet' },
      { id: 'claude-opus-4-20250514', label: 'Claude Opus 4' },
    ],
  },
  {
    id: 'openai',
    name: 'OpenAI / ChatGPT',
    shortName: 'ChatGPT',
    description: 'Model seri GPT-4.1 & penalaran o3-mini untuk verifikasi celah keamanan & taint analysis.',
    defaultBaseUrl: 'https://api.openai.com/v1',
    editableBaseUrl: false,
    apiKeyPlaceholder: 'sk-proj-...',
    suggestedModels: [
      { id: 'gpt-4.1', label: 'GPT-4.1' },
      { id: 'gpt-4o', label: 'GPT-4o' },
      { id: 'o3-mini', label: 'o3-mini (Reasoning)' },
      { id: 'gpt-4.1-mini', label: 'GPT-4.1 Mini' },
    ],
  },
  {
    id: 'openrouter',
    name: 'OpenRouter',
    shortName: 'OpenRouter',
    description: 'Satu API key untuk akses ratusan model: Claude, GPT, DeepSeek R1, Qwen Coder, Llama, dll.',
    defaultBaseUrl: 'https://openrouter.ai/api/v1',
    editableBaseUrl: false,
    apiKeyPlaceholder: 'sk-or-v1-...',
    suggestedModels: [
      { id: 'openrouter/free', label: 'Free Models Router (Gratis)' },
      { id: 'deepseek/deepseek-r1:free', label: 'DeepSeek R1 (Gratis)' },
      { id: 'meta-llama/llama-3.3-70b-instruct:free', label: 'Llama 3.3 70B (Gratis)' },
      { id: 'anthropic/claude-3.7-sonnet', label: 'Claude 3.7 Sonnet (OR)' },
      { id: 'openai/gpt-4.1-mini', label: 'GPT-4.1 Mini (OR)' },
      { id: 'qwen/qwen-2.5-coder-32b-instruct', label: 'Qwen 2.5 Coder 32B' },
    ],
  },
  {
    id: '9router',
    name: '9Router',
    shortName: '9Router',
    description: 'Gateway agregator AI multi-model kompatibel OpenAI. Base URL dapat disesuaikan dengan endpoint akun Anda.',
    defaultBaseUrl: 'https://api.9router.com/v1',
    editableBaseUrl: true,
    apiKeyPlaceholder: 'sk-9r-... atau API key 9Router Anda',
    suggestedModels: [
      { id: 'claude-3-7-sonnet', label: 'claude-3-7-sonnet' },
      { id: 'gpt-4o', label: 'gpt-4o' },
      { id: 'deepseek-r1', label: 'deepseek-r1' },
      { id: 'gemini-2.5-pro', label: 'gemini-2.5-pro' },
    ],
  },
  {
    id: 'gemini_byok',
    name: 'Google Gemini (Key Pribadi)',
    shortName: 'Gemini BYOK',
    description: 'Hubungkan API Key Google AI Studio pribadi Anda untuk kuota penuh tanpa batasan demo.',
    defaultBaseUrl: 'https://generativelanguage.googleapis.com',
    editableBaseUrl: false,
    apiKeyPlaceholder: 'AIzaSy...',
    suggestedModels: [
      { id: 'gemini-3.8-flash', label: 'gemini-3.8-flash (Publik Terbaru)' },
      { id: 'gemini-4-hydrogen', label: 'gemini-4-hydrogen (Gratis)' },
      { id: 'gemini-3.1-flash-lite', label: 'gemini-3.1-flash-lite (Gratis)' },
      { id: 'gemini-4-neon', label: 'gemini-4-neon (Pro)' },
    ],
  },
  {
    id: 'custom_openai',
    name: 'Custom OpenAI-Compatible',
    shortName: 'Custom API',
    description: 'Dukung DeepSeek API, Groq, Together, Mistral, Fireworks, LiteLLM, atau gateway HTTPS pribadi lainnya.',
    defaultBaseUrl: 'https://api.deepseek.com/v1',
    editableBaseUrl: true,
    apiKeyPlaceholder: 'sk-...',
    suggestedModels: [
      { id: 'deepseek-reasoner', label: 'DeepSeek Reasoner (R1)' },
      { id: 'deepseek-chat', label: 'DeepSeek Chat (V3)' },
      { id: 'llama-3.3-70b-versatile', label: 'Llama 3.3 70B (Groq)' },
      { id: 'codestral-latest', label: 'Mistral Codestral' },
    ],
  },
];

export interface CustomProviderQuickPreset {
  name: string;
  consoleUrl: string;
  baseUrl: string;
  sampleModelId: string;
  keyPrefix: string;
}

export interface ProviderDocumentationGuide {
  providerId: AIProviderId;
  title: string;
  subtitle: string;
  consoleName: string;
  consoleUrl: string;
  keyPrefix: string;
  billingNote: string;
  steps: string[];
  recommendedModelNote: string;
  troubleshooting: Array<{ symptom: string; solution: string }>;
  customQuickPresets?: CustomProviderQuickPreset[];
}

export const PROVIDER_DOCUMENTATION_GUIDES: ProviderDocumentationGuide[] = [
  {
    providerId: 'anthropic',
    title: 'Anthropic Claude',
    subtitle: 'Direkomendasikan untuk audit kode kompleks, pelacakan taint lintas file, dan deteksi business logic flaws.',
    consoleName: 'Anthropic Console',
    consoleUrl: 'https://console.anthropic.com/settings/keys',
    keyPrefix: 'sk-ant-api03-...',
    billingNote:
      'API Anthropic menggunakan sistem kredit prabayar di Anthropic Console (terpisah dari langganan chat Claude Pro/Max).',
    steps: [
      'Buka Anthropic Console melalui tautan resmi di atas lalu masuk menggunakan akun Anthropic Anda.',
      'Pastikan saldo kredit aktif tersedia di menu Plans & Billing (minimal $5 untuk mengaktifkan panggilan API).',
      'Navigasikan ke menu API Keys di panel kiri, lalu klik tombol Create Key.',
      'Beri nama kunci (misal: "NusaShield-SAST"), pilih Workspace, lalu klik Add.',
      'Salin kunci yang diawali sk-ant-api03-... segera karena hanya ditampilkan satu kali, lalu tempelkan ke form Provider Settings.',
    ],
    recommendedModelNote:
      'Gunakan claude-sonnet-4-20250514 atau claude-3-7-sonnet-latest untuk keseimbangan terbaik antara akurasi analisis keamanan dan kecepatan respons.',
    troubleshooting: [
      {
        symptom: 'Error 400 / Credit balance is too low',
        solution: 'Tambahkan kredit API di menu Billing Anthropic Console. Langganan Claude.ai web tidak mencakup kuota API.',
      },
      {
        symptom: 'Error 401 Authentication Error',
        solution: 'Pastikan tidak ada spasi di awal/akhir key dan key belum dicabut (revoked) dari Console.',
      },
    ],
  },
  {
    providerId: 'gemini_byok',
    title: 'Google Gemini (Key Pribadi)',
    subtitle: 'Cocok untuk konteks proyek besar (jendela konteks jutaan token) dengan opsi Free Tier maupun Pay-as-you-go.',
    consoleName: 'Google AI Studio',
    consoleUrl: 'https://aistudio.google.com/apikey',
    keyPrefix: 'AIzaSy...',
    billingNote:
      'Google AI Studio menyediakan Free Tier dengan batas permintaan per menit (RPM) serta opsi Billing Google Cloud untuk kuota produksi lebih tinggi.',
    steps: [
      'Buka Google AI Studio API Keys dan masuk menggunakan akun Google Anda.',
      'Klik tombol Create API key di sudut kanan atas halaman.',
      'Pilih proyek Google Cloud yang sudah ada atau buat proyek baru untuk mengikat API key.',
      'Salin API key yang berawalan AIzaSy... dari daftar kunci yang dibuat.',
      'Kembali ke NusaShield, pilih preset Gemini BYOK, tempelkan API key, lalu klik Uji Koneksi API.',
    ],
    recommendedModelNote:
      'Pilih gemini-4-hydrogen (gratis/free-tier) untuk triage & deep scan, gemini-3.1-flash-lite untuk kecepatan tinggi, atau gemini-4-neon bila memakai key berbayar.',
    troubleshooting: [
      {
        symptom: 'Error 429 Resource Exhausted / Rate Limit',
        solution: 'Batas RPM Free Tier tercapai. Tunggu 30–60 detik, gunakan gemini-4-hydrogen atau gemini-3.1-flash-lite, atau aktifkan billing pada proyek AI Studio Anda.',
      },
      {
        symptom: 'API key not valid',
        solution: 'Pastikan key dibuat dari Google AI Studio (Generative Language API aktif) dan tidak dibatasi HTTP referrer di Cloud Console.',
      },
    ],
  },
  {
    providerId: 'openai',
    title: 'OpenAI / ChatGPT',
    subtitle: 'Mendukung seri GPT-4.1, GPT-4o, dan model penalaran o3-mini untuk verifikasi eksploitasi terstruktur.',
    consoleName: 'OpenAI Platform',
    consoleUrl: 'https://platform.openai.com/api-keys',
    keyPrefix: 'sk-proj-...',
    billingNote:
      'Akses API membutuhkan kredit di OpenAI Platform Billing (berbeda dengan langganan ChatGPT Plus di chatgpt.com).',
    steps: [
      'Kunjungi OpenAI Platform API Keys dan login menggunakan akun OpenAI Anda.',
      'Buka Settings -> Billing untuk memastikan kredit API Anda mencukupi.',
      'Pada halaman API Keys, klik tombol Create new secret key.',
      'Masukkan nama kunci (misal: "NusaShield Audit"), pilih Project & permission "All", lalu klik Create secret key.',
      'Salin kunci yang diawali sk-proj-... dan tempelkan ke kolom API Key pada preset ChatGPT.',
    ],
    recommendedModelNote:
      'Gunakan gpt-4.1 untuk akurasi audit kode modern dan kepatuhan JSON schema yang stabil, atau o3-mini untuk analisis logika mendalam.',
    troubleshooting: [
      {
        symptom: 'Error 429 insufficient_quota',
        solution: 'Saldo kredit OpenAI API habis atau metode pembayaran belum ditambahkan di platform.openai.com/settings/organization/billing.',
      },
      {
        symptom: 'Model not found (404)',
        solution: 'Beberapa model terbaru memerlukan verifikasi organisasi atau tier penggunaan tertentu; coba gunakan gpt-4o atau gpt-4.1-mini.',
      },
    ],
  },
  {
    providerId: 'openrouter',
    title: 'OpenRouter',
    subtitle: 'Satu API key terpadu untuk mengakses ratusan model lintas vendor (Claude, GPT, DeepSeek R1, Qwen Coder, Llama).',
    consoleName: 'OpenRouter Keys',
    consoleUrl: 'https://openrouter.ai/keys',
    keyPrefix: 'sk-or-v1-...',
    billingNote:
      'Bayar sesuai pemakaian (pay-per-token) lintas vendor dari satu saldo. Tersedia pula model berakhiran :free untuk pengujian ringan.',
    steps: [
      'Masuk atau daftar akun baru di OpenRouter melalui tautan resmi di atas.',
      'Buka menu Credits jika ingin mengisi saldo, atau cek daftar model gratis yang tersedia.',
      'Masuk ke halaman Keys, lalu klik Create Key.',
      'Isi nama kunci (opsional: tentukan Credit Limit agar pengeluaran tetap terkendali) lalu klik Create.',
      'Salin kunci berawalan sk-or-v1-... dan gunakan format Model ID vendor/model (contoh: anthropic/claude-3.7-sonnet).',
    ],
    recommendedModelNote:
      'Coba deepseek/deepseek-r1 atau anthropic/claude-3.7-sonnet untuk pemindaian Zero-Day & Logic Flaws berkualitas tinggi.',
    troubleshooting: [
      {
        symptom: 'Error 400 Invalid Model ID',
        solution: 'OpenRouter mewajibkan prefix vendor di depan nama model, misalnya openai/gpt-4.1 atau qwen/qwen-2.5-coder-32b-instruct.',
      },
      {
        symptom: 'Error 402 Payment Required',
        solution: 'Saldo kredit OpenRouter tidak cukup untuk estimasi max_tokens permintaan; tambahkan saldo atau pilih model berbiaya lebih hemat.',
      },
    ],
  },
  {
    providerId: '9router',
    title: '9Router',
    subtitle: 'Gateway agregator multi-model kompatibel OpenAI dengan dukungan Base URL fleksibel sesuai region/akun Anda.',
    consoleName: 'Portal 9Router',
    consoleUrl: 'https://9router.com',
    keyPrefix: 'sk-...',
    billingNote:
      'Menggunakan kuota atau saldo token dari akun gateway 9Router Anda. Pastikan Base URL sesuai instruksi di dashboard akun.',
    steps: [
      'Masuk ke dashboard akun 9Router Anda dan buka bagian API Keys / Token Management.',
      'Buat token baru (Create Token) lalu salin nilai API Key yang dihasilkan.',
      'Catat alamat Base URL endpoint yang tertera di dokumentasi dashboard (umumnya berakhiran /v1, misal: https://api.9router.com/v1).',
      'Pilih preset 9Router di NusaShield, sesuaikan Endpoint Base URL jika berbeda, lalu tempelkan API Key Anda.',
      'Pilih atau ketik Model ID yang aktif pada paket 9Router Anda, kemudian klik Uji Koneksi API.',
    ],
    recommendedModelNote:
      'Pastikan penulisan Model ID (misal: claude-3-7-sonnet atau deepseek-r1) sama persis dengan daftar model yang diizinkan pada token 9Router Anda.',
    troubleshooting: [
      {
        symptom: 'Gagal terhubung / Base URL ditolak',
        solution: 'Pastikan Base URL diawali https:// (bukan http:// atau IP lokal) dan mengarah ke root API /v1 tanpa menambahkan /chat/completions.',
      },
      {
        symptom: 'Error 401 / Invalid Token',
        solution: 'Periksa masa berlaku token dan kuota token di halaman Token Management 9Router.',
      },
    ],
  },
  {
    providerId: 'custom_openai',
    title: 'Custom OpenAI-Compatible',
    subtitle: 'Hubungkan DeepSeek API, Groq, Mistral, Together AI, Fireworks, atau proxy HTTPS LiteLLM internal organisasi Anda.',
    consoleName: 'Dokumentasi Provider Pilihan',
    consoleUrl: 'https://platform.deepseek.com/api_keys',
    keyPrefix: 'sk-... / gsk_...',
    billingNote:
      'Setiap layanan kompatibel OpenAI memiliki portal billing dan batas kuota masing-masing. Semua endpoint wajib menggunakan HTTPS publik.',
    steps: [
      'Buat API Key di portal developer layanan pilihan Anda (contoh: DeepSeek, Groq, atau Mistral di daftar preset cepat bawah).',
      'Salin Endpoint Base URL berformat HTTPS yang berakhir di /v1 (jangan sertakan /chat/completions karena otomatis ditambahkan).',
      'Pilih preset Custom API di NusaShield, isi Base URL, Model ID, dan API Key Anda.',
      'Klik Uji Koneksi API untuk memverifikasi respons endpoint sebelum memulai pemindaian SAST.',
    ],
    recommendedModelNote:
      'DeepSeek Reasoner (deepseek-reasoner) sangat kuat untuk pelacakan celah logika, sementara Groq (llama-3.3-70b-versatile) menawarkan kecepatan inferensi tinggi.',
    troubleshooting: [
      {
        symptom: 'Endpoint diblokir oleh validasi keamanan',
        solution: 'Demi mencegah celah SSRF, NusaShield hanya mengizinkan domain publik HTTPS (alamat localhost, 127.0.0.1, dan IP jaringan privat diblokir).',
      },
      {
        symptom: 'Response JSON tidak valid saat triage',
        solution: 'Pilih model berkemampuan instruction-following kuat (minimal 32B+ parameter) agar output audit JSON selalu konsisten.',
      },
    ],
    customQuickPresets: [
      {
        name: 'DeepSeek API',
        consoleUrl: 'https://platform.deepseek.com/api_keys',
        baseUrl: 'https://api.deepseek.com/v1',
        sampleModelId: 'deepseek-reasoner',
        keyPrefix: 'sk-...',
      },
      {
        name: 'Groq Cloud',
        consoleUrl: 'https://console.groq.com/keys',
        baseUrl: 'https://api.groq.com/openai/v1',
        sampleModelId: 'llama-3.3-70b-versatile',
        keyPrefix: 'gsk_...',
      },
      {
        name: 'Mistral AI',
        consoleUrl: 'https://console.mistral.ai/api-keys',
        baseUrl: 'https://api.mistral.ai/v1',
        sampleModelId: 'codestral-latest',
        keyPrefix: 'mistral-...',
      },
      {
        name: 'Together AI',
        consoleUrl: 'https://api.together.xyz/settings/api-keys',
        baseUrl: 'https://api.together.xyz/v1',
        sampleModelId: 'Qwen/Qwen2.5-Coder-32B-Instruct',
        keyPrefix: 'tgp_v1_...',
      },
    ],
  },
];

export function getProviderDisplayName(config: AIProviderConfig): string {
  if (config.provider === 'server_default') {
    const modeLabel =
      config.thinkingMode === 'deep' ||
      config.id === 'builtin-openrouter-deep' ||
      config.id === 'builtin-gemini-pro'
        ? 'Mendalam'
        : 'Cepat';
    return `Server OpenRouter (${config.modelId} · ${modeLabel})`;
  }
  const preset = EXTERNAL_PROVIDER_PRESETS.find((p) => p.id === config.provider);
  return `${config.label || preset?.shortName || config.provider} · ${config.modelId}`;
}

export function getProviderShortBadge(config: AIProviderConfig): string {
  if (config.provider === 'server_default') {
    const modeTag =
      config.thinkingMode === 'deep' ||
      config.id === 'builtin-openrouter-deep' ||
      config.id === 'builtin-gemini-pro'
        ? 'OR · Mendalam'
        : 'OR · Cepat';
    return `${config.modelId} (${modeTag})`;
  }
  return config.modelId;
}

# Security Summary

**Reviewed Files:**
- `.env.example`, `lib/gemini-server.ts`, `lib/ai-provider-server.ts`, `lib/api-validation.ts`
- `app/api/sast/test-provider/route.ts`, `app/api/sast/triage/route.ts`, `app/api/sast/deepscan/route.ts`, `app/api/sast/zeroday-hunt/route.ts`, `app/api/sast/chat/route.ts`
- `lib/sast-engines.ts`, `lib/report-generator.ts`, `lib/sample-project.ts`
- `components/ResultsSplitWorkspaceView.tsx`, `components/WorkspaceSetupView.tsx`, `components/AIProviderManagerPanel.tsx`, `next.config.ts`

**Issues Resolved:**
1. **SSRF, DNS Rebinding, & Secret Redaction in Custom AI Gateway (`lib/ai-provider-server.ts`)**: Upgraded `validateExternalHttpsUrl` to resolve hostnames via `dns.lookup(host, { all: true })` and block all private, loopback, CGNAT, link-local, cloud metadata (`169.254.169.254`), IPv4-mapped IPv6 (`::ffff:...`), non-443 ports, URL credentials, query strings, and fragments; added `AbortSignal.timeout(45_000)` and `redirect: 'error'` on upstream `fetch` calls; added `sanitizeUpstreamSnippet` to redact `sk-*`, `AIza*`, and `Bearer *` tokens in upstream error responses.
2. **Unbounded Payload DoS, Missing Input Validation, & VFS Tool Traversal (`lib/api-validation.ts`, `app/api/sast/*`)**: Added `safeParseJsonBody` (hard 2 MB limit, 32 KB on `test-provider`, clean `400`/`413` responses), `sanitizeVirtualFiles` (max 80 files / 80 KB per file / 900 KB total), `sanitizeFindingsInput` (max 120 findings, clamped `cvssScore` `0..10` and line numbers `1..100000`), `sanitizeVfsPath`, and `sanitizeProviderConfigInput`. Hardened `executeVFSTool` in `chat/route.ts` to block path traversal on `readFile`/`analyzeBusinessLogic`, enforce 2-char minimum keywords in `searchCode`, and cap tool outputs at 24 KB.
3. **Zip-Bomb & Zip-Slip Hardening (`lib/sast-engines.ts`, `components/WorkspaceSetupView.tsx`)**: Added pre-decompression `uncompressedSize` checks, `MAX_ZIP_ENTRIES` (2,000), `MAX_EXTRACTED_FILES` (150), `MAX_SINGLE_FILE_BYTES` (250 KB), and cumulative `MAX_TOTAL_VFS_BYTES` (3 MB) limits; switched extraction to `uint8array` decoding with null-byte binary rejection; normalized Windows backslashes (`\`) and blocked encoded traversal (`%2e%2e`) before and after prefix stripping; added `AbortSignal.timeout(10_000)` to `api.osv.dev` queries; reset file input state on selection.
4. **Markdown Injection / XSS & Export Filename Sanitization (`lib/report-generator.ts`, `components/ResultsSplitWorkspaceView.tsx`)**: Added `escapeInlineMarkdown`, `escapeBlockMarkdown`, `wrapSafeCodeBlock` (dynamic backtick fence length preventing fence breakout), and `sanitizeReportFilename` for `.md`/`.json` downloads; hardened `<Markdown>` Copilot rendering with `safeMarkdownUrlTransform` (`http:`/`https:` allowlist) and disabled `<img>` rendering.
5. **HTTP Security Headers (`next.config.ts`)**: Added `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, and `X-DNS-Prefetch-Control: off` while preserving iframe preview compatibility.

### Safeguards Verified
- `GEMINI_API_KEY` remains strictly server-side (`lib/gemini-server.ts`) with zero `NEXT_PUBLIC_` exposure; `lib/sample-project.ts` contains only intentional static SAST demo fixtures.
- `bun audit` transitive/dev findings (build-time `postcss`, dev CLI `firebase-tools`/`eslint-config-next`, and `@google/genai` -> `uuid`) do not expose runtime user-supplied CSS or CLI execution paths in the Next.js app.

---

## PoC Verification

### 1. SSRF & DNS Rebinding Defense on Custom Endpoints
- **Scenario**: User or attacker submits `baseUrl: "https://169.254.169.254.nip.io/v1"` or `"https://user:pass@localhost:8080/v1"` to `/api/sast/test-provider`.
- **Trace**: `sanitizeProviderConfigInput` -> `generateUnifiedJson` -> `resolveOpenAICompatibleEndpoint` -> `validateExternalHttpsUrl` rejects embedded credentials, non-443 ports, and blocked hostnames immediately, and for `*.nip.io` runs `dns.lookup(host, { all: true })` which resolves to `169.254.169.254` and throws an HTTP 400 error before any `fetch()` occurs.

### 2. Oversized Payload & VFS Path Traversal in SAST APIs
- **Scenario**: Malicious request posts >2 MB JSON to `/api/sast/triage` or sends `{"path": "../../.env"}` to Copilot's `readFile` tool in `/api/sast/chat`.
- **Trace**: `safeParseJsonBody` checks `content-length` and decoded byte size against `MAX_API_JSON_BODY_BYTES` and rejects with HTTP `413`; `executeVFSTool` passes `args.path` through `sanitizeVfsPath`, which splits path segments and rejects `..`, leading `/`, backslashes, and `%2e%2e`, returning `"Path file tidak valid atau ditolak oleh validasi keamanan VFS."`.

### 3. Zip-Bomb & Zip-Slip Archive Protection
- **Scenario**: Archive contains >2,000 entries, a compressed entry inflating >250 KB, or a path such as `pkg/..\..\etc\passwd` / `pkg/%2e%2e/secret`.
- **Trace**: `extractZipToVFS` enforces `entries.length <= 2000`, validates every path with `isSuspiciousZipPath` (blocking backslashes, `%2e%2e`, and `.`/`..` segments) before and after `commonRootPrefix` stripping, checks `uncompressedSize` and `rawBytes.byteLength <= 250 KB`, and bounds total decompressed VFS size to 3 MB.

### 4. Markdown / XSS Neutralization in Copilot & Exported Reports
- **Scenario**: Third-party AI provider returns `[Click](javascript:alert(1))` or `![pixel](https://tracker.invalid/x.png)` in Copilot chat, or vulnerable code contains ```` ``` ```` to break Markdown code fences.
- **Trace**: `ResultsSplitWorkspaceView` renders `<Markdown>` with `safeMarkdownUrlTransform` (strips non-`http:`/`https:` schemes) and `img: () => null`; `generateMarkdownReport` wraps code snippets with `wrapSafeCodeBlock` using a backtick fence longer than any run inside the snippet and escapes inline metadata & HTML angle brackets.

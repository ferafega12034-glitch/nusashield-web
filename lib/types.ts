export type AuditProfileMode = 'egov' | 'umkm';

export type AIModelOption = string;

export type AIProviderId =
  | 'server_default'
  | 'gemini_byok'
  | 'anthropic'
  | 'openai'
  | 'openrouter'
  | '9router'
  | 'custom_openai';

export interface AIProviderConfig {
  id: string;
  label: string;
  provider: AIProviderId;
  modelId: string;
  thinkingMode?: 'fast' | 'deep';
  apiKey?: string;
  baseUrl?: string;
}

export type SeverityLevel = 'Critical' | 'High' | 'Medium' | 'Low';

export type EngineType =
  | 'SAST_PATTERN'
  | 'LOGIC_ZERODAY_HEURISTIC'
  | 'AI_ZERO_DAY_HUNTER'
  | 'SECRET_SCAN'
  | 'DEPENDENCY_OSV';

export type FindingCategory =
  | 'OWASP_SAST'
  | 'BUSINESS_LOGIC'
  | 'ZERO_DAY_HEURISTIC'
  | 'SECRET'
  | 'DEPENDENCY';

export type VerificationStatus = 'verified' | 'pending' | 'ignored';

export interface UserSession {
  id: string;
  name: string;
  email: string;
  organization: string;
  role: string;
  profileMode: AuditProfileMode;
}

export interface VirtualFile {
  path: string;
  name: string;
  language: string;
  content: string;
  size: number;
  lines: number;
}

export interface RawFinding {
  id: string;
  engine: EngineType;
  category?: FindingCategory;
  ruleId: string;
  title: string;
  severity: SeverityLevel;
  cwe: string;
  owasp: string;
  cvssScore: number;
  filePath: string;
  lineStart: number;
  lineEnd: number;
  vulnerableCode: string;
  baselinePatch: string;
  description: string;
  exploitationImpact: string;
  remediationSteps: string;
  packageName?: string;
  packageVersion?: string;
  fixedVersion?: string;
  cveIds?: string[];
}

export interface DeepScanStep {
  file: string;
  line: number;
  step: string;
  snippet: string;
}

export interface DeepScanAnalysis {
  taintSource: string;
  taintSink: string;
  propagationPath: DeepScanStep[];
  sanitizationStatus: string;
  verdict: 'RENTAN (TERBUKTI EXPLOITABLE)' | 'TERSANITASI PARSIAL' | 'AMAN (FALSE POSITIVE)';
  crossFileProof: string;
  recommendedFix: string;
  analyzedAt: string;
}

export interface AuditFinding extends RawFinding {
  isFalsePositive: boolean;
  confidence: 'High' | 'Medium' | 'Low';
  verificationStatus: VerificationStatus;
  securePatch: string;
  aiTriageReasoning: string;
  deepScanResult?: DeepScanAnalysis;
}

export interface TerminalLogEntry {
  id: string;
  timestamp: string;
  engine:
    | 'SYSTEM'
    | 'ENGINE_1_SAST'
    | 'ENGINE_1B_LOGIC_ZERODAY'
    | 'ENGINE_2_SECRET'
    | 'ENGINE_3_OSV'
    | 'ENGINE_4_AI_HUNTER';
  level: 'info' | 'warn' | 'error' | 'success';
  message: string;
}

export interface VFSToolCallTrace {
  toolName: 'listFiles' | 'readFile' | 'searchCode' | 'analyzeBusinessLogic';
  args: Record<string, string>;
  resultSummary: string;
}

export interface CopilotMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  timestamp: string;
  toolCalls?: VFSToolCallTrace[];
}

export interface AuditHistoryRecord {
  id: string;
  projectName: string;
  timestamp: string;
  profileMode: AuditProfileMode;
  modelUsed: AIModelOption;
  securityScore: number;
  totalFiles: number;
  totalLines: number;
  counts: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    verified: number;
    ignored: number;
  };
  executiveSummary: string;
  findings: AuditFinding[];
}

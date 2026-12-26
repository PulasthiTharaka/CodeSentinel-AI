/** API contract. Keep in sync with backend/src/types.ts. */
export const SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Info'] as const;
export type Severity = (typeof SEVERITIES)[number];

export const CATEGORIES = ['Security', 'Logic/Edge Cases', 'Dependencies', 'Performance', 'AI-Generated Smells'] as const;
export type Category = (typeof CATEGORIES)[number];

export type FindingSource = 'secrets' | 'patterns' | 'gitleaks' | 'npm-audit' | 'registry-check' | 'semgrep' | 'cross-file' | 'supply-chain' | 'dast' | 'ai';

export interface CodeFix {
  before: string;
  after: string;
  /** 1-based line where `before` starts. */
  startLine: number;
}

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  category: Category;
  cwe: string | null;
  file: string;
  line: number;
  /** 0-100 */
  confidence: number;
  explanation: string;
  recommendation: string;
  source: FindingSource;
  fix: CodeFix | null;
  /** Generic sample of the safe pattern. Never contains the audited code. */
  exampleFix?: string;
  /** Set when the AI layer reviewed a static hit and judged it a false positive. */
  likelyFalsePositive?: boolean;
  /** The AI layer called this a false positive, but it is too serious to dismiss without a person. Still counts. */
  aiDisputed?: boolean;
  reviewNote?: string;
  /** Feature the file belongs to, such as "Orders". */
  module?: string;
}

export interface Endpoint {
  /** An HTTP method, or PAGE for a client-side route. */
  method: string;
  path: string;
  file: string;
  line: number;
  authHint: boolean;
  /** Request body fields the handler reads. */
  bodyFields?: string[];
  /** Top-level fields of the JSON the handler sends back. */
  responseFields?: string[];
  /** Tables or collections the handler touches. */
  data?: string[];
  /** Components a PAGE route renders, used to match forms to pages. */
  components?: string[];
  module?: string;
}

export interface FormInfo {
  file: string;
  fields: string[];
  module?: string;
}

export const UAT_TYPES = ['Happy Path', 'Negative', 'Boundary/Edge', 'Role/Auth', 'Error Handling', 'Concurrency', 'Session Expiry'] as const;
export type UatType = (typeof UAT_TYPES)[number];

export interface UatCase {
  id: string;
  module: string;
  type: UatType;
  scenario: string;
  preconditions: string;
  steps: string[];
  expectedResult: string;
  priority: 'High' | 'Medium' | 'Low';
  status: 'Pending' | 'Pass' | 'Fail';
}

export type EngineState = 'ok' | 'skipped' | 'unavailable' | 'partial' | 'error';
export interface EngineStatus {
  id: string;
  label: string;
  state: EngineState;
  message: string;
}

/** An accessibility or hygiene result. Kept apart from findings, which drive the health score. */
export interface QualityIssue {
  rule: string;
  severity: Severity;
  file: string;
  line: number;
  detail: string;
  recommendation: string;
  /** Guideline or topic, such as "WCAG 1.1.1". */
  reference: string;
  module?: string;
}
export interface A11yReport {
  filesChecked: number;
  elementsChecked: number;
  /** May be higher than issues.length, which is capped. */
  totalIssues: number;
  issues: QualityIssue[];
}
export interface HygieneReport {
  metrics: {
    codeFiles: number; codeLines: number; longestFile: string; longestFileLines: number; oversizedFiles: number; deeplyNestedFiles: number;
    duplicateBlocks: number; unusedExports: number; consoleLogs: number; testFiles: number; testCommand: boolean;
    /** Missing on scans saved before these were counted. */
    anyTypes?: number; suppressions?: number;
  };
  totalIssues: number;
  issues: QualityIssue[];
}

/** Size of one feature or folder. Findings are counted by the viewer, because triage changes them. */
export interface AreaStat { name: string; files: number; lines: number }
export interface LanguageStat extends AreaStat {
  /** Built-in rules that apply to this language. */
  rules?: number;
  findings?: number;
}
export interface SkippedGroup { reason: string; files: number; folders: number }

/** How much of the project an AI provider really read. */
export interface AiCoverage {
  /** Code files that could be sent. */
  eligible: number;
  audited: number;
  highRisk: number;
  highRiskAudited: number;
  requests: number;
  failedRequests: number;
  /** High-risk files that were not read, riskiest first. Capped. */
  missedHighRisk: string[];
}

/** One request found in frontend code, and the backend route that answers it. */
export interface ApiLink {
  method: string;
  path: string;
  file: string;
  line: number;
  state: 'matched' | 'missing' | 'wrong-method' | 'unknown';
  route: string | null;
  routeFile: string | null;
  signIn: boolean;
  /** Tables or collections the route touches. */
  data: string[];
  /** Feature the calling file belongs to. */
  module?: string;
}

export type LicenseKind = 'permissive' | 'weak-copyleft' | 'copyleft' | 'restricted' | 'unknown';
export interface SupplyChainReport {
  /** Packages whose license is known from a lockfile or the npm registry. */
  packages: number;
  /** Where the package list came from, in words. */
  basis: string;
  licenses: { name: string; kind: LicenseKind; packages: number; examples: string[] }[];
  /** Packages that run their own script while they are installed. */
  installScripts: string[];
  deprecated: number;
  unpinned: number;
}

/** One check of a running site. */
export interface LiveCheck { name: string; status: 'pass' | 'fail' | 'skipped'; detail: string }
export interface LiveReport {
  target: string;
  checkedAt: string;
  requests: number;
  checks: LiveCheck[];
}

export interface ProjectReport {
  structure: string;
  stack: string[];
  parts: { path: string; kind: string; stack: string[] }[];
  coverage: {
    /** Files seen, not counting folders that were never opened. */
    found: number;
    scanned: number;
    /** Program files among the scanned ones. */
    sourceFiles: number;
    skipped: SkippedGroup[];
    languages: LanguageStat[];
    ai: AiCoverage | null;
    statement: string;
  };
  modules: AreaStat[];
  folders: AreaStat[];
  links: {
    apiCalls: number;
    matched: number;
    items: ApiLink[];
    uncalledRoutes: number;
    collections: { name: string; files: number; rules: boolean; modules?: string[] }[];
  };
  supplyChain?: SupplyChainReport;
}

export interface ScanResult {
  scanId: string;
  projectName: string;
  sourceType: 'zip' | 'folder' | 'local' | 'github' | 'snippet';
  createdAt: string;
  durationMs: number;
  summary: string;
  healthScore: number;
  severityCounts: Record<Severity, number>;
  categoryCounts: Record<Category, number>;
  fileStats: { scanned: number; ignored: number; totalLines: number; aiAudited: number };
  findings: Finding[];
  endpoints: Endpoint[];
  forms: FormInfo[];
  uatCases: UatCase[];
  engines: EngineStatus[];
  accessibility: A11yReport;
  hygiene: HygieneReport;
  project: ProjectReport;
  /** Result of the live check, when a running site was given. */
  live?: LiveReport;
  /** Mechanical fixes as a git patch. Holds code, so it never leaves this computer for the cloud. */
  patch?: string;
  /** Name of the AI provider that audited the code, or null for a static-only scan. */
  aiProvider: string | null;
  aiModel: string | null;
}

/** Steps shown while a scan runs, in order. */
export const PHASES = ['files', 'static', 'graph', 'ai', 'tests'] as const;
export type Phase = (typeof PHASES)[number];

export type JobState = 'queued' | 'running' | 'done' | 'failed' | 'cancelled';

export interface LoadTestConfig {
  targetUrl: string;
  vus: number;
  durationSec: number;
  rampUpSec: number;
}

/** One request in a load scenario. Rendered into k6 code by a fixed template. */
export interface LoadStep {
  name: string;
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  path: string;
  body: string | null;
  expectedStatuses: number[];
  weight: number;
  requiresAuth: boolean;
  /** Feature the request belongs to. */
  group?: string;
}

export interface LoadRunResult {
  summary: {
    p95: number; p99: number; avg: number; max: number;
    requests: number; rps: number; errorRate: number;
  };
  timeline: { t: number; p95: number; p99: number; rps: number; errorRate: number }[];
}

// ---------- Frontend-only shapes ----------

export const ISSUE_STATUSES = ['Open', 'In Progress', 'Fixed', 'Ignored'] as const;
export type IssueStatus = (typeof ISSUE_STATUSES)[number];
export type UatStatus = UatCase['status'];

/** Small document read by the dashboard and history lists. */
export interface ScanSummary {
  scanId: string;
  projectName: string;
  sourceType: ScanResult['sourceType'];
  createdAt: string;
  summary: string;
  healthScore: number;
  severityCounts: Record<Severity, number>;
  categoryCounts: Record<Category, number>;
  uatCount: number;
  aiProvider: string | null;
  aiModel: string | null;
  isDemo: boolean;
}

/** Larger document, read only when a scan is opened. */
export interface ScanDetails {
  scanId: string;
  durationMs: number;
  fileStats: ScanResult['fileStats'];
  findings: Finding[];
  findingStatus: Record<string, IssueStatus>;
  endpoints: Endpoint[];
  forms: FormInfo[];
  uatCases: UatCase[];
  engines: EngineStatus[];
  /** Findings left out of cloud storage because of the document size limit. */
  omittedFindings: number;
  /** Missing on scans saved before these checks existed. */
  accessibility?: A11yReport;
  hygiene?: HygieneReport;
  project?: ProjectReport;
  live?: LiveReport;
  /** Kept only in this browser. */
  patch?: string;
  /** Set while reading: the cloud record is shortened and this browser has no full copy. */
  shortened?: boolean;
}

export interface FullScan {
  summary: ScanSummary;
  details: ScanDetails;
}

export interface AiStatus {
  provider: string;
  ready: boolean;
  label: string | null;
  model: string | null;
  cost: 'free' | 'local' | 'paid' | null;
  privacy: string | null;
  /** What to change in backend/.env when not ready. */
  setup: string | null;
}

export interface Health {
  authRequired: boolean;
  authConfigured: boolean;
  ai: AiStatus;
  semgrep: boolean;
  gitleaks: boolean;
  k6: boolean;
  k6Runner: boolean;
  k6Limits: { hosts: string[]; vus: number; durationSec: number };
  maxUploadMb: number;
  /** True when this backend may read folders on the computer it runs on. */
  localPathScan?: boolean;
  /** Sites the live check may contact: any that the user confirms, or only the listed ones. */
  liveCheck?: { anyHost: boolean; hosts: string[] };
}

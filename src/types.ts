export type Severity = 'critical' | 'error' | 'warning' | 'info';

export type FrameworkPreset = 'auto' | 'laravel' | 'nextjs' | 'vite' | 'nuxt' | 'both' | 'none';

export type FindingCategory =
  | 'parity'
  | 'secret'
  | 'drift'
  | 'laravel'
  | 'nextjs'
  | 'vite'
  | 'nuxt'
  | 'gitignore'
  | 'usage';

export interface EnvEntry {
  key: string;
  value: string;
  line: number;
  quoted: 'single' | 'double' | 'none';
  rawLength: number;
}

export interface DuplicateKey {
  key: string;
  lines: number[];
}

export interface ParsedEnv {
  entries: EnvEntry[];
  map: Record<string, EnvEntry>;
  duplicates: DuplicateKey[];
}

export interface Finding {
  ruleId: string;
  severity: Severity;
  category: FindingCategory;
  message: string;
  key?: string;
  file?: string;
  line?: number;
  suggestion?: string;
  maskedValue?: string;
}

export interface DiffResult {
  onlyInA: string[];
  onlyInB: string[];
  emptyMismatch: Array<{
    key: string;
    aEmpty: boolean;
    bEmpty: boolean;
  }>;
  valueDiff: string[];
  identical: string[];
}

export interface UsageReference {
  key: string;
  file: string;
  line: number;
  framework: 'node' | 'laravel';
}

export interface UsageResult {
  references: UsageReference[];
  missingInExample: string[];
  missingInEnv: string[];
}

export interface AuditOptions {
  cwd?: string;
  envPath?: string;
  examplePath?: string;
  preset?: FrameworkPreset;
  forceProd?: boolean;
  strict?: boolean;
  scanCode?: boolean;
  checkUsage?: boolean;
  checkGitignore?: boolean;
}

export interface AuditSummary {
  critical: number;
  error: number;
  warning: number;
  info: number;
  total: number;
}

export interface AuditReport {
  cwd: string;
  envFile: string;
  exampleFile: string;
  detectedFrameworks: Array<'laravel' | 'nextjs' | 'vite' | 'nuxt'>;
  findings: Finding[];
  summary: AuditSummary;
  score: number;
  passed: boolean;
  usage?: UsageResult;
}

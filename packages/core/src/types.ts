export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type Severity = (typeof SEVERITIES)[number];
export type Confidence = 'high' | 'medium' | 'low';
export const MODULES = ['security', 'performance', 'seo', 'content', 'code'] as const;
export type ModuleName = (typeof MODULES)[number];

export interface Finding {
  id: string;
  ruleId: string;
  module: ModuleName;
  title: string;
  description: string;
  severity: Severity;
  confidence: Confidence;
  /** Affected components or URLs. */
  affected: string[];
  evidence: string[];
  detectionMethod: string;
  remediation: string;
  automatable: boolean;
  validation: string;
}

export type FindingInput = Omit<Finding, 'id' | 'module' | 'confidence' | 'automatable' | 'evidence'> & {
  confidence?: Confidence;
  automatable?: boolean;
  evidence?: string[];
};

/** A check that did not run is reported, so silence is never read as "passed". */
export interface CheckRecord {
  id: string;
  status: 'passed' | 'failed' | 'skipped';
  detail?: string;
}

export interface Measurement {
  target: string;
  metric: string;
  value: number;
  unit: 'ms' | 'bytes' | 'count';
  measuredAt: string;
  conditions: string;
}

export interface ScanResult {
  module: ModuleName;
  findings: Finding[];
  checks: CheckRecord[];
  measurements: Measurement[];
  startedAt: string;
  finishedAt: string;
}

export interface AuditReport {
  site: string;
  generatedAt: string;
  findings: Finding[];
  summary: Record<Severity, number>;
  results: ScanResult[];
}

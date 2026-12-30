import { createHash } from 'node:crypto';
import {
  SEVERITIES,
  type AuditReport,
  type CheckRecord,
  type Finding,
  type FindingInput,
  type Measurement,
  type ModuleName,
  type ScanResult,
} from './types.js';

const MAX_LIST = 25;

/** Collects the output of one scanner. */
export class Scan {
  private readonly findings: Finding[] = [];
  private readonly checks: CheckRecord[] = [];
  private readonly measurements: Measurement[] = [];
  private readonly startedAt = new Date().toISOString();

  constructor(private readonly module: ModuleName) {}

  add(input: FindingInput): void {
    const affected = [...new Set(input.affected)];
    const evidence = input.evidence ?? [];
    const id = createHash('sha256')
      .update(`${input.ruleId}|${[...affected].sort().join('|')}`)
      .digest('hex')
      .slice(0, 10);
    this.findings.push({
      confidence: 'high',
      automatable: false,
      ...input,
      id: `${this.module.slice(0, 3).toUpperCase()}-${id}`,
      module: this.module,
      affected: capList(affected),
      evidence: capList(evidence),
    });
  }

  measure(m: Omit<Measurement, 'measuredAt'>): void {
    this.measurements.push({ ...m, measuredAt: new Date().toISOString() });
  }

  skip(id: string, detail: string): void {
    this.checks.push({ id, status: 'skipped', detail });
  }

  /** Runs one check. An error skips that check without aborting the scan. */
  async check(id: string, run: () => Promise<void> | void): Promise<void> {
    const before = this.findings.length;
    try {
      await run();
      this.checks.push({ id, status: this.findings.length > before ? 'failed' : 'passed' });
    } catch (error) {
      this.skip(id, error instanceof Error ? error.message : String(error));
    }
  }

  result(): ScanResult {
    return {
      module: this.module,
      findings: this.findings,
      checks: this.checks,
      measurements: this.measurements,
      startedAt: this.startedAt,
      finishedAt: new Date().toISOString(),
    };
  }
}

function capList(items: string[]): string[] {
  if (items.length <= MAX_LIST) return items;
  return [...items.slice(0, MAX_LIST), `... and ${items.length - MAX_LIST} more`];
}

const CONFIDENCE_RANK = { high: 0, medium: 1, low: 2 };

export function prioritize(findings: Finding[]): Finding[] {
  const unique = new Map(findings.map((f) => [f.id, f]));
  return [...unique.values()].sort(
    (a, b) =>
      SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) ||
      CONFIDENCE_RANK[a.confidence] - CONFIDENCE_RANK[b.confidence] ||
      a.ruleId.localeCompare(b.ruleId),
  );
}

export function buildReport(site: string, results: ScanResult[]): AuditReport {
  const findings = prioritize(results.flatMap((r) => r.findings));
  const summary = Object.fromEntries(
    SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length]),
  ) as AuditReport['summary'];
  return { site, generatedAt: new Date().toISOString(), findings, summary, results };
}

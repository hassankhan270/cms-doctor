import { appendFile, mkdir, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { buildReport, MODULES, toMarkdown, toPdf, type AuditReport, type ModuleName, type ScanResult } from '@cms-guardian/core';
import { findProjectConfig, loadConfig, WordPressAdapter } from '@cms-guardian/wordpress-adapter';
import { scanContent } from '@cms-guardian/content-agent';
import { scanPerformance } from '@cms-guardian/performance-agent';
import { scanSecurity } from '@cms-guardian/security-agent';

/** A new adapter per run, so no scan reuses stale page fetches. */
export const connect = async () => new WordPressAdapter(await loadConfig());

export function dataDir(): string {
  const config = findProjectConfig();
  return process.env.CMS_GUARDIAN_DATA_DIR ?? (config ? dirname(config) : join(process.cwd(), '.cms-guardian'));
}

export async function runAudit(modules: readonly ModuleName[] = MODULES): Promise<AuditReport> {
  const wp = await connect();
  await wp.testConnection(); // Fail early and clearly on bad credentials.
  const scanners: Record<ModuleName, () => Promise<ScanResult>> = {
    security: () => scanSecurity(wp, { vulnFeed: process.env.CMS_GUARDIAN_VULN_FEED }),
    performance: () => scanPerformance(wp),
    content: () => scanContent(wp),
  };
  // Performance runs first and alone, so other scans do not skew its timings.
  const order = [...modules].sort((a, b) => Number(b === 'performance') - Number(a === 'performance'));
  const results: ScanResult[] = [];
  for (const name of order) results.push(await scanners[name]());
  const report = buildReport(wp.baseUrl.href, results);
  await save(report);
  return report;
}

const reportName = (report: AuditReport) => report.generatedAt.replace(/[:.]/g, '-');

export const pdfPath = (report: AuditReport) => join(dataDir(), 'reports', `${reportName(report)}.pdf`);

async function save(report: AuditReport): Promise<void> {
  const dir = join(dataDir(), 'reports');
  await mkdir(dir, { recursive: true });
  await writeFile(join(dir, `${reportName(report)}.json`), JSON.stringify(report, null, 2), { mode: 0o600 });
  await writeFile(join(dir, `${reportName(report)}.md`), toMarkdown(report), { mode: 0o600 });
  await writeFile(pdfPath(report), await toPdf(report), { mode: 0o600 });
}

export async function logAction(tool: string, outcome: 'ok' | 'error'): Promise<void> {
  await mkdir(dataDir(), { recursive: true });
  const config = await loadConfig().catch(() => undefined);
  const entry = { at: new Date().toISOString(), tool, target: config?.baseUrl, actor: config?.username, outcome };
  await appendFile(join(dataDir(), 'audit.log'), `${JSON.stringify(entry)}\n`, { mode: 0o600 });
}

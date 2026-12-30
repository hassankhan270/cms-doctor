import { appendFile, mkdir, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { buildReport, MODULES, toMarkdown, toPdf, type AuditReport, type ModuleName, type ScanResult } from '@cms-guardian/core';
import { findProjectConfig, loadConfig, WordPressAdapter } from '@cms-guardian/wordpress-adapter';
import { scanContent, scanSeo } from '@cms-guardian/content-agent';
import { scanPerformance } from '@cms-guardian/performance-agent';
import { scanCode, scanSecurity } from '@cms-guardian/security-agent';

/** A new adapter per run, so no scan reuses stale page fetches. */
export const connect = async () => new WordPressAdapter(await loadConfig());

export function dataDir(): string {
  const config = findProjectConfig();
  return process.env.CMS_GUARDIAN_DATA_DIR ?? (config ? dirname(config) : join(process.cwd(), '.cms-guardian'));
}

/** Optional checks. Each one is off unless asked for. */
export interface AuditOptions {
  /** Sends the home page address to Google PageSpeed Insights. */
  pagespeed?: boolean;
  pagespeedKey?: string;
  /** Local folder for the source code scan. */
  source?: string;
  /** Sends dependency names and versions to api.osv.dev. */
  osv?: boolean;
  /** Downloaded vulnerability feed (JSON). */
  vulnFeed?: string;
}

export async function runAudit(modules: readonly ModuleName[] = MODULES, options: AuditOptions = {}): Promise<AuditReport> {
  const wp = await connect();
  await wp.testConnection(); // Fail early and clearly on bad credentials.
  const scanners: Record<ModuleName, () => Promise<ScanResult>> = {
    security: () => scanSecurity(wp, { vulnFeed: options.vulnFeed }),
    performance: () =>
      scanPerformance(wp, {
        pageSpeed: { enabled: options.pagespeed, apiKey: options.pagespeedKey },
      }),
    seo: () => scanSeo(wp),
    content: () => scanContent(wp),
    code: () => scanCode({ sourceDir: options.source, osv: options.osv }),
  };
  // Performance runs first and alone, so other scans do not skew its timings.
  const order = [...modules].sort((a, b) => Number(b === 'performance') - Number(a === 'performance'));
  const results: ScanResult[] = [];
  for (const name of order) results.push(await scanners[name]());
  const report = buildReport(wp.baseUrl.href, results);
  await save(report);
  return report;
}

/** Visible in the project root, next to the hidden .cms-guardian settings folder. */
export function reportsDir(): string {
  const data = process.env.CMS_GUARDIAN_DATA_DIR;
  return data ? join(data, 'reports') : join(dirname(dataDir()), 'cms-guardian-reports');
}

const reportName = (report: AuditReport) => report.generatedAt.replace(/[:.]/g, '-');

export const pdfPath = (report: AuditReport) => join(reportsDir(), `${reportName(report)}.pdf`);

async function save(report: AuditReport): Promise<void> {
  const dir = reportsDir();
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

import type { HttpResponse, Scan, Severity } from '@cms-guardian/core';
import type { Diagnostics, WordPressAdapter } from '@cms-guardian/wordpress-adapter';
import { parse } from 'node-html-parser';

export interface PageSpeedOptions {
  /** Sends the home page address to Google. Off unless asked for. */
  enabled?: boolean;
  apiKey?: string;
}

type Page = { url: string; response: HttpResponse };

/** Google's "good" limits for field and lab metrics. */
const VITALS: [audit: string, label: string, good: number, unit: 'ms' | 'count'][] = [
  ['largest-contentful-paint', 'Largest Contentful Paint', 2500, 'ms'],
  ['cumulative-layout-shift', 'Cumulative Layout Shift', 0.1, 'count'],
  ['total-blocking-time', 'Total Blocking Time', 200, 'ms'],
];

export async function coreWebVitals(scan: Scan, url: string, options: PageSpeedOptions): Promise<void> {
  if (!options.enabled) {
    scan.skip('core-web-vitals', 'Use --pagespeed to measure with Google PageSpeed Insights');
    return;
  }
  await scan.check('core-web-vitals', async () => {
    const query = new URLSearchParams({ url, strategy: 'mobile', category: 'performance' });
    if (options.apiKey) query.set('key', options.apiKey);
    const response = await fetch(`https://www.googleapis.com/pagespeedonline/v5/runPagespeed?${query}`, {
      signal: AbortSignal.timeout(120_000),
    });
    if (!response.ok) throw new Error(`PageSpeed Insights returned HTTP ${response.status}`);
    const lighthouse = ((await response.json()) as any).lighthouseResult;
    const conditions = 'PageSpeed Insights lab run, mobile, home page only';
    const score = lighthouse?.categories?.performance?.score;
    if (typeof score !== 'number') throw new Error('PageSpeed Insights returned no performance score');
    scan.measure({ target: url, metric: 'lighthouse-performance-score', value: Math.round(score * 100), unit: 'count', conditions });
    for (const [audit, label, good, unit] of VITALS) {
      const value = lighthouse.audits?.[audit]?.numericValue;
      if (typeof value !== 'number') continue;
      const shown = unit === 'ms' ? Math.round(value) : Math.round(value * 1000) / 1000;
      scan.measure({ target: url, metric: audit, value: shown, unit, conditions });
      if (value > good) {
        scan.add({
          ruleId: `performance.${audit}`, title: `${label} is above the good limit`, severity: 'medium', confidence: 'medium',
          affected: [url], evidence: [`${shown}${unit === 'ms' ? ' ms' : ''}, good is ${good} or less`],
          description: 'A lab measurement. Real visitor data may differ.', detectionMethod: conditions,
          remediation: 'Open the PageSpeed Insights report for the page and follow its largest opportunities.',
          validation: 'Re-run several times; lab results vary.',
        });
      }
    }
  });
}

/** Weight and caching of the site's own scripts and stylesheets. */
export async function assetChecks(scan: Scan, wp: WordPressAdapter, pages: Page[]): Promise<void> {
  const found = pages.map(({ url, response }) => {
    const root = parse(response.body);
    const own = (selector: string, attribute: string) =>
      root.querySelectorAll(selector).flatMap((el) => {
        const target = URL.parse(el.getAttribute(attribute) ?? '', url);
        return target && target.origin === wp.baseUrl.origin ? [target.href] : [];
      });
    return { url, root, assets: [...new Set([...own('script[src]', 'src'), ...own('link[rel="stylesheet"]', 'href')])] };
  });

  const add = (ruleId: string, title: string, severity: Severity, hits: [url: string, note: string][], description: string, remediation: string) => {
    if (!hits.length) return;
    scan.add({
      ruleId: `performance.${ruleId}`, title, severity, confidence: 'medium', description, remediation,
      affected: hits.map(([u]) => u), evidence: hits.map(([u, note]) => `${u}: ${note}`),
      detectionMethod: 'HTTP response and static HTML analysis', validation: 'Re-run the performance scan.',
    });
  };

  await scan.check('dom-size', () =>
    add('large-dom', 'Large number of page elements', 'low',
      found.flatMap((p) => {
        const n = p.root.querySelectorAll('*').length;
        return n > 1500 ? [[p.url, `${n} elements`]] : [];
      }),
      'Large pages are slower to style and update.', 'Simplify page builder layouts.'));

  await scan.check('image-dimensions', () =>
    add('image-dimensions', 'Images without width and height', 'low',
      found.flatMap((p) => {
        const n = p.root.querySelectorAll('img').filter((i) => !i.getAttribute('width') || !i.getAttribute('height')).length;
        return n ? [[p.url, `${n} image(s)`]] : [];
      }),
      'The layout can shift while they load.', 'Set width and height on images.'));

  await scan.check('static-assets', async () => {
    const all = [...new Set(found.flatMap((p) => p.assets))];
    const fetched = new Map<string, HttpResponse>();
    await Promise.all(all.slice(0, 60).map(async (url) => {
      const response = await wp.http.request(url).catch(() => undefined);
      if (response?.status === 200) fetched.set(url, response);
    }));
    add('asset-caching', 'Static files without browser caching', 'low',
      [...fetched].flatMap(([url, r]) =>
        /max-age=[1-9]/.test(String(r.headers['cache-control'] ?? '')) || r.headers.expires ? [] : [[url, 'no max-age or expires']]),
      'Returning visitors download them again.', 'Set long cache lifetimes for versioned assets.');
    add('heavy-assets', 'Heavy scripts and stylesheets', 'medium',
      found.flatMap((p) => {
        const bytes = p.assets.reduce((sum, a) => sum + (fetched.get(a)?.transferBytes ?? 0), 0);
        return bytes > 500_000 ? [[p.url, `${bytes} bytes transferred`]] : [];
      }),
      'More than 500 KB of the site\'s own CSS and JavaScript.', 'Remove unused plugins and load assets only where needed.');
    if (all.length > 60) scan.skip('remaining-assets', `${all.length - 60} asset(s) beyond the limit of 60`);
  });
}

/** Database health from the companion plugin. */
export async function databaseChecks(scan: Scan, wp: WordPressAdapter): Promise<void> {
  let database: Diagnostics['database'];
  try {
    database = (await wp.diagnostics()).database;
  } catch (error) {
    scan.skip('database-health', `Companion plugin unavailable: ${(error as Error).message}`);
    return;
  }
  if (!database) {
    scan.skip('database-health', 'Companion plugin 0.2.0 or later is needed');
    return;
  }
  const d = database;
  await scan.check('database-health', () => {
    const add = (ruleId: string, title: string, severity: Severity, evidence: string, description: string, remediation: string) =>
      scan.add({
        ruleId: `performance.${ruleId}`, title, severity, description, remediation, evidence: [evidence],
        affected: [wp.baseUrl.href], detectionMethod: 'CMS Guardian companion plugin', validation: 'Re-run the performance scan.',
      });
    if (d.autoloadBytes > 800_000) {
      add('autoload', 'Large autoloaded options', 'medium', `${d.autoloadBytes} bytes`, 'They load on every request.', 'Back up, then stop autoloading data that is rarely used.');
    }
    if (d.revisions > 1000) add('revisions', 'Many post revisions', 'low', `${d.revisions} revisions`, 'They enlarge the database.', 'Back up, prune, and set WP_POST_REVISIONS.');
    if (d.expiredTransients > 100) add('expired-transients', 'Expired transients are piling up', 'low', `${d.expiredTransients} expired`, 'Scheduled cleanup may not be running.', 'Check that WP-Cron runs.');
    if (!d.objectCache) add('no-object-cache', 'No persistent object cache', 'info', 'not in use', 'Repeated queries reach the database.', 'Consider Redis or Memcached if the host offers it.');
  });
}

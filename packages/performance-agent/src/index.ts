import { Scan, type HttpResponse, type ScanResult } from '@cms-guardian/core';
import type { WordPressAdapter } from '@cms-guardian/wordpress-adapter';
import { parse } from 'node-html-parser';
import { assetChecks, coreWebVitals, databaseChecks, type PageSpeedOptions } from './extra.js';

export const THRESHOLDS = {
  ttfbMs: 800,
  restMs: 1000,
  htmlBytes: 200_000,
  imageBytes: 300_000,
  scripts: 20,
  stylesheets: 10,
  thirdPartyHosts: 5,
};

const CONDITIONS = 'single request from the scanning machine, no browser rendering';

export async function scanPerformance(wp: WordPressAdapter, options: { maxPages?: number; pageSpeed?: PageSpeedOptions } = {}): Promise<ScanResult> {
  const scan = new Scan('performance');
  const pages: { url: string; response: HttpResponse }[] = [];

  await scan.check('page-fetch', async () => {
    const urls = new Set([wp.baseUrl.href]);
    for (const item of (await wp.content()).items) urls.add(item.link);
    // Sequential, so requests do not inflate each other's timings.
    for (const url of [...urls].slice(0, options.maxPages ?? 5)) {
      if (new URL(url).origin !== wp.baseUrl.origin) continue;
      const response = await wp.page(url);
      if (response.status !== 200) continue;
      pages.push({ url, response });
      for (const [metric, value, unit] of [
        ['time-to-first-byte', response.ttfbMs, 'ms'],
        ['html-download-time', response.totalMs, 'ms'],
        ['html-size', response.decodedBytes, 'bytes'],
      ] as const) {
        scan.measure({ target: url, metric, value, unit, conditions: CONDITIONS });
      }
    }
    if (!pages.length) throw new Error('No page returned HTTP 200');
  });

  if (!pages.length) return scan.result();

  const rule = async (id: string, find: (p: (typeof pages)[number]) => string | undefined, meta: {
    title: string; description: string; remediation: string; severity: 'medium' | 'low'; validation: string;
  }) =>
    scan.check(id, () => {
      const hits = pages.flatMap((p) => {
        const evidence = find(p);
        return evidence ? [{ url: p.url, evidence }] : [];
      });
      if (!hits.length) return;
      scan.add({
        ...meta, ruleId: `performance.${id}`, confidence: 'medium', affected: hits.map((h) => h.url),
        evidence: hits.map((h) => `${h.url}: ${h.evidence}`), detectionMethod: 'HTTP response and static HTML analysis',
      });
    });

  await rule('slow-ttfb', ({ response }) => (response.ttfbMs > THRESHOLDS.ttfbMs ? `${response.ttfbMs} ms` : undefined), {
    title: 'Slow server response', severity: 'medium', description: `Time to first byte exceeds ${THRESHOLDS.ttfbMs} ms.`,
    remediation: 'Enable page caching and profile slow plugins or queries.', validation: 'Re-measure several times from the same machine.',
  });
  await rule('large-html', ({ response }) => (response.decodedBytes > THRESHOLDS.htmlBytes ? `${response.decodedBytes} bytes` : undefined), {
    title: 'Large HTML documents', severity: 'low', description: 'Large markup delays parsing.',
    remediation: 'Reduce inline CSS/JS and deeply nested builder markup.', validation: 'HTML size is below the threshold.',
  });
  await rule('no-compression', ({ response }) =>
    !response.headers['content-encoding'] && response.decodedBytes > 1400 ? `${response.decodedBytes} bytes sent uncompressed` : undefined, {
    title: 'Responses are not compressed', severity: 'medium', description: 'Text is sent without gzip or Brotli.',
    remediation: 'Enable compression in the web server or CDN.', validation: 'The response has a content-encoding header.',
  });
  await rule('no-cache-headers', ({ response }) => {
    const h = response.headers;
    const cacheControl = String(h['cache-control'] ?? '');
    const cached = /max-age=[1-9]/.test(cacheControl) || h['x-cache'] || h['cf-cache-status'] || h['x-litespeed-cache'] || h.age;
    return cached ? undefined : `cache-control: ${cacheControl || 'absent'}`;
  }, {
    title: 'No sign of page caching', severity: 'low', description: 'Headers do not show that pages are cached.',
    remediation: 'Add a page cache or CDN. Ignore if caching is internal and timings are good.',
    validation: 'Responses show cache headers.',
  });

  const parsed = new Map(pages.map((p) => [p.url, parse(p.response.body)]));
  const count = (id: string, selector: string, limit: number, label: string) =>
    rule(id, ({ url }) => {
      const n = parsed.get(url)!.querySelectorAll(selector).length;
      return n > limit ? `${n} ${label}` : undefined;
    }, {
      title: `Many ${label}`, severity: 'low', description: `More than ${limit} ${label} on a page.`,
      remediation: 'Remove unused plugins and combine or defer assets.', validation: `Count is ${limit} or fewer.`,
    });
  await count('scripts', 'script[src]', THRESHOLDS.scripts, 'external scripts');
  await count('stylesheets', 'link[rel="stylesheet"]', THRESHOLDS.stylesheets, 'stylesheets');

  await rule('third-party', ({ url }) => {
    const hosts = new Set<string>();
    for (const el of parsed.get(url)!.querySelectorAll('script[src], link[rel="stylesheet"], iframe[src]')) {
      const src = el.getAttribute('src') ?? el.getAttribute('href');
      if (!src) continue;
      const host = URL.parse(src, url)?.host;
      if (host && host !== wp.baseUrl.host) hosts.add(host);
    }
    return hosts.size > THRESHOLDS.thirdPartyHosts ? [...hosts].join(', ') : undefined;
  }, {
    title: 'Many third-party origins', severity: 'low', description: 'Each origin adds connection overhead.',
    remediation: 'Remove or self-host third-party assets.', validation: 'Fewer external origins load.',
  });
  await rule('render-blocking', ({ url }) => {
    const n = parsed.get(url)!.querySelectorAll('head script[src]')
      .filter((s) => !s.hasAttribute('defer') && !s.hasAttribute('async') && s.getAttribute('type') !== 'module').length;
    return n ? `${n} blocking script(s) in <head>` : undefined;
  }, {
    title: 'Render-blocking scripts', severity: 'low', description: 'Scripts in the head delay first paint.',
    remediation: 'Add defer or async where safe.', validation: 'No blocking scripts remain in the head.',
  });
  await rule('lazy-loading', ({ url }) => {
    // The first images are usually above the fold and should not be lazy.
    const n = parsed.get(url)!.querySelectorAll('img').slice(3).filter((i) => i.getAttribute('loading') !== 'lazy').length;
    return n ? `${n} image(s) after the third without loading="lazy"` : undefined;
  }, {
    title: 'Below-the-fold images not lazy-loaded', severity: 'low', description: 'Images load before they are needed.',
    remediation: 'Add loading="lazy" to below-the-fold images.', validation: 'Those images carry the attribute.',
  });

  await scan.check('rest-latency', async () => {
    const url = wp.restUrl('/wp/v2/posts');
    const times: number[] = [];
    for (let i = 0; i < 3; i++) times.push((await wp.http.request(url)).totalMs);
    const median = times.sort((a, b) => a - b)[1]!;
    scan.measure({ target: url, metric: 'rest-response-median', value: median, unit: 'ms', conditions: 'median of 3 anonymous requests' });
    if (median > THRESHOLDS.restMs) {
      scan.add({
        ruleId: 'performance.slow-rest', title: 'Slow REST API', severity: 'medium', confidence: 'medium', affected: [url],
        description: `Median response exceeds ${THRESHOLDS.restMs} ms.`, evidence: [`${times.join(', ')} ms`],
        detectionMethod: 'Timed requests', remediation: 'Profile plugins hooked into REST; add object caching.',
        validation: 'Median is below the threshold.',
      });
    }
  });

  await scan.check('large-images', async () => {
    const images = (await wp.media()).items.filter((m) => m.mime_type.startsWith('image/'));
    const large = images.filter((m) => (m.media_details?.filesize ?? 0) > THRESHOLDS.imageBytes);
    if (large.length) {
      scan.add({
        ruleId: 'performance.large-images', title: `${large.length} large original image(s)`, severity: 'medium', confidence: 'medium',
        affected: large.map((m) => m.source_url), evidence: large.map((m) => `${m.source_url}: ${m.media_details!.filesize} bytes`),
        description: 'Originals are large. WordPress may serve smaller sizes, so check which pages use the full file.',
        detectionMethod: 'Media library metadata', remediation: 'Resize, compress and convert to WebP or AVIF.',
        validation: 'Served files are below the threshold.',
      });
    }
    const legacy = images.filter((m) => ['image/jpeg', 'image/png'].includes(m.mime_type));
    if (legacy.length) {
      scan.add({
        ruleId: 'performance.legacy-formats', title: `${legacy.length} JPEG/PNG image(s)`, severity: 'info', confidence: 'low',
        affected: legacy.map((m) => m.source_url), description: 'Modern formats are usually smaller. A plugin or CDN may already convert these.',
        detectionMethod: 'Media library MIME types', remediation: 'Serve WebP or AVIF.', validation: 'Pages receive modern formats.',
      });
    }
  });

  await assetChecks(scan, wp, pages);
  await databaseChecks(scan, wp);
  await coreWebVitals(scan, wp.baseUrl.href, options.pageSpeed ?? {});
  scan.skip('database-queries', 'Individual queries are not profiled; use a tool such as Query Monitor');
  return scan.result();
}

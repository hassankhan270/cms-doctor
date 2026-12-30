import { Scan, type ScanResult, type Severity } from '@cms-guardian/core';
import type { WordPressAdapter } from '@cms-guardian/wordpress-adapter';
import { parse } from 'node-html-parser';

export interface SeoOptions {
  maxPages?: number;
}

type Hit = { url: string; note?: string };

/** True when the rules for every crawler block the whole site. */
export function blocksAll(robots: string): boolean {
  let agents: string[] = [];
  let inRules = false;
  let blocked = false;
  for (const line of robots.split('\n')) {
    const [, key, value] = line.replace(/#.*/, '').match(/^\s*([\w-]+)\s*:\s*(.*?)\s*$/) ?? [];
    if (!key) continue;
    if (key.toLowerCase() === 'user-agent') {
      if (inRules) agents = [];
      inRules = false;
      agents.push(value!);
    } else {
      inRules = true;
      if (agents.includes('*') && key.toLowerCase() === 'disallow' && value === '/') blocked = true;
      if (agents.includes('*') && key.toLowerCase() === 'allow' && value === '/') return false;
    }
  }
  return blocked;
}

export async function scanSeo(wp: WordPressAdapter, options: SeoOptions = {}): Promise<ScanResult> {
  const scan = new Scan('seo');
  const base = wp.baseUrl.href;

  const report = (ruleId: string, title: string, severity: Severity, hits: Hit[], description: string, remediation: string) => {
    if (!hits.length) return;
    scan.add({
      ruleId: `seo.${ruleId}`, title, severity, description, remediation,
      affected: hits.map((h) => h.url), evidence: hits.flatMap((h) => (h.note ? [`${h.url}: ${h.note}`] : [])),
      detectionMethod: 'Anonymous requests to the public site', validation: 'Re-run the SEO scan.',
    });
  };
  // robots.txt and sitemaps live at the origin root.
  const root = (path: string) => new URL(path, wp.baseUrl.origin).href;

  await scan.check('robots', async () => {
    const url = root('/robots.txt');
    const response = await wp.http.request(url);
    const found = response.status === 200 && /^\s*user-agent\s*:/im.test(response.body);
    if (!found) {
      report('no-robots', 'No robots.txt', 'low', [{ url }], 'Crawlers get no guidance.', 'Publish a robots.txt.');
    } else if (blocksAll(response.body)) {
      report('robots-blocks-all', 'robots.txt blocks all crawlers', 'high', [{ url }], 'Search engines cannot crawl the site.', 'Remove "Disallow: /" unless the site is meant to be hidden.');
    }
  });

  await scan.check('sitemap', async () => {
    const robots = await wp.http.request(root('/robots.txt'));
    const declared = robots.status === 200 ? [...robots.body.matchAll(/^\s*sitemap\s*:\s*(\S+)/gim)].map((m) => m[1]!) : [];
    for (const url of [...declared, wp.url('wp-sitemap.xml'), wp.url('sitemap_index.xml'), wp.url('sitemap.xml')]) {
      const response = await wp.http.request(url).catch(() => undefined);
      if (response?.status === 200 && /<(urlset|sitemapindex)\b/.test(response.body)) return;
    }
    report('no-sitemap', 'No XML sitemap found', 'medium', [{ url: base }], 'Search engines may miss pages.', 'Enable the sitemap in WordPress or an SEO plugin.');
  });

  await scan.check('pages', async () => {
    const urls = new Set([base, ...(await wp.content()).items.map((i) => i.link)]);
    const limit = options.maxPages ?? 20;
    const hits: Record<string, Hit[]> = {};
    const hit = (key: string, url: string, note?: string) => (hits[key] ??= []).push({ url, note });
    const titles: [string, string][] = [];
    const descriptions: [string, string][] = [];

    for (const url of [...urls].slice(0, limit)) {
      if (new URL(url).origin !== wp.baseUrl.origin) continue;
      const response = await wp.page(url);
      if (response.status !== 200) continue;
      const doc = parse(response.body);
      const meta = (selector: string) => doc.querySelector(selector)?.getAttribute('content')?.trim() ?? '';
      const title = doc.querySelector('title')?.text.trim() ?? '';
      const description = meta('meta[name="description"]');
      const canonical = doc.querySelector('link[rel="canonical"]')?.getAttribute('href');
      const robots = `${meta('meta[name="robots"]')} ${response.headers['x-robots-tag'] ?? ''}`;

      if (!title) hit('page-title', url);
      else {
        titles.push([title.toLowerCase(), url]);
        if (title.length < 15 || title.length > 60) hit('title-length', url, `${title.length} characters`);
      }
      if (!description) hit('meta-description', url);
      else {
        descriptions.push([description.toLowerCase(), url]);
        if (description.length < 70 || description.length > 160) hit('description-length', url, `${description.length} characters`);
      }
      if (/noindex/i.test(robots)) hit(url === base ? 'home-noindex' : 'noindex', url);
      if (!canonical) hit('canonical', url);
      else if (URL.parse(canonical, url)?.href.replace(/\/$/, '') !== url.replace(/\/$/, '')) hit('canonical-elsewhere', url, canonical);
      if (!doc.querySelector('script[type="application/ld+json"]') && !doc.querySelector('[itemtype]')) hit('structured-data', url);
      if (!meta('meta[property="og:title"]') || !meta('meta[property="og:image"]')) hit('open-graph', url);
      if (!meta('meta[name="viewport"]')) hit('viewport', url);
      if (!doc.querySelector('html')?.getAttribute('lang')) hit('lang', url);
      const h1 = doc.querySelectorAll('h1').length;
      if (h1 !== 1) hit('h1-count', url, `${h1} H1 elements`);
    }
    for (const [key, pairs] of [['duplicate-page-title', titles], ['duplicate-description', descriptions]] as const) {
      for (const group of Map.groupBy(pairs, (p) => p[0]).values()) {
        if (group.length > 1) for (const [text, url] of group) hit(key, url, text);
      }
    }

    const emit = (key: string, title: string, severity: Severity, description: string, remediation: string) =>
      report(key, title, severity, hits[key] ?? [], description, remediation);
    emit('home-noindex', 'Home page is hidden from search engines', 'high', 'A noindex directive removes it from results.', 'Turn off "Discourage search engines" and check the SEO plugin.');
    emit('noindex', 'Pages marked noindex', 'info', 'They will not appear in search. This may be intended.', 'Confirm each one is meant to be hidden.');
    emit('page-title', 'Pages without a <title>', 'medium', 'Search results need a title.', 'Fix the theme or SEO plugin.');
    emit('duplicate-page-title', 'Pages share a <title>', 'low', 'Search results cannot tell them apart.', 'Write a distinct title for each.');
    emit('title-length', 'Titles too short or too long', 'low', 'Aim for 15 to 60 characters.', 'Rewrite the titles.');
    emit('meta-description', 'Missing meta descriptions', 'low', 'Search engines will pick their own snippet.', 'Write descriptions with an SEO plugin.');
    emit('duplicate-description', 'Duplicate meta descriptions', 'low', 'Each page should describe itself.', 'Write a distinct description for each.');
    emit('description-length', 'Meta descriptions too short or too long', 'info', 'Aim for 70 to 160 characters.', 'Rewrite the descriptions.');
    emit('canonical', 'Missing canonical links', 'low', 'Duplicate URLs may be indexed.', 'Add canonical tags.');
    emit('canonical-elsewhere', 'Canonical points to another address', 'low', 'This page may be left out of search. This may be intended.', 'Check the canonical target.');
    emit('structured-data', 'No structured data', 'info', 'Rich results are unavailable.', 'Add schema markup.');
    emit('open-graph', 'Incomplete Open Graph tags', 'low', 'Shared links get a poor preview.', 'Set og:title and og:image.');
    emit('viewport', 'No mobile viewport tag', 'medium', 'The page is not sized for phones.', 'Add a viewport meta tag in the theme.');
    emit('lang', 'No page language declared', 'low', 'Screen readers and search engines must guess.', 'Set the lang attribute on <html>.');
    emit('h1-count', 'Pages without exactly one H1', 'low', 'A single main heading states the topic.', 'Use one H1 per page.');
    if (urls.size > limit) scan.skip('remaining-pages', `${urls.size - limit} page(s) beyond the limit of ${limit}`);
  });

  scan.skip('rankings-and-backlinks', 'Needs Search Console or a third-party SEO service, not integrated');
  return scan.result();
}

import { Scan, type ScanResult, type Severity } from '@cms-guardian/core';
import type { WordPressAdapter, WpContent } from '@cms-guardian/wordpress-adapter';
import { parse, type HTMLElement } from 'node-html-parser';

export interface ContentOptions {
  thinWords?: number;
  staleDays?: number;
  maxLinks?: number;
  maxPages?: number;
}

interface Doc {
  item: WpContent;
  root: HTMLElement;
  title: string;
  words: string[];
}

export function shingles(words: string[], size = 5): Set<string> {
  const out = new Set<string>();
  for (let i = 0; i + size <= words.length; i++) out.add(words.slice(i, i + size).join(' '));
  return out;
}

export function similarity(a: Set<string>, b: Set<string>): number {
  if (!a.size || !b.size) return 0;
  let shared = 0;
  for (const s of a) if (b.has(s)) shared++;
  return shared / (a.size + b.size - shared);
}

export function headingProblems(root: HTMLElement): string[] {
  const levels = root.querySelectorAll('h1, h2, h3, h4, h5, h6').map((h) => Number(h.tagName[1]));
  const problems: string[] = [];
  if (levels.includes(1)) problems.push('H1 inside body content (the theme usually adds one)');
  let previous = 1;
  for (const level of levels) {
    if (level > previous + 1) problems.push(previous === 1 ? `First subheading is H${level}, expected H2` : `H${previous} followed by H${level}`);
    previous = level;
  }
  return [...new Set(problems)];
}

export async function scanContent(wp: WordPressAdapter, options: ContentOptions = {}): Promise<ScanResult> {
  const { thinWords = 300, staleDays = 365, maxLinks = 100, maxPages = 20 } = options;
  const scan = new Scan('content');
  let docs: Doc[] = [];

  await scan.check('content-fetch', async () => {
    const { items, total } = await wp.content();
    docs = items.map((item) => {
      const root = parse(item.content.rendered);
      return {
        item, root,
        title: parse(item.title.rendered).text.trim(),
        words: root.structuredText.toLowerCase().match(/[\p{L}\p{N}'’-]+/gu) ?? [],
      };
    });
    if (total > items.length) scan.skip('full-coverage', `Only ${items.length} of ${total} items were reviewed`);
  });
  if (!docs.length) return scan.result();

  const report = (ruleId: string, title: string, severity: Severity, hits: { url: string; note?: string }[],
    description: string, remediation: string, confidence: 'high' | 'medium' | 'low' = 'high') => {
    if (!hits.length) return;
    scan.add({
      ruleId: `content.${ruleId}`, title, severity, confidence, description, remediation,
      affected: hits.map((h) => h.url), evidence: hits.flatMap((h) => (h.note ? [`${h.url}: ${h.note}`] : [])),
      detectionMethod: 'Analysis of published posts and pages', validation: 'Re-run the content scan.',
    });
  };

  await scan.check('titles', () => {
    report('missing-title', 'Content without a title', 'medium', docs.filter((d) => !d.title).map((d) => ({ url: d.item.link })),
      'Titles drive navigation and search results.', 'Add a descriptive title.');
    const byTitle = Map.groupBy(docs.filter((d) => d.title), (d) => d.title.toLowerCase());
    report('duplicate-title', 'Duplicate titles', 'low',
      [...byTitle.values()].filter((g) => g.length > 1).flat().map((d) => ({ url: d.item.link, note: d.title })),
      'Pages with the same title compete and confuse readers.', 'Give each item a distinct title.');
  });

  await scan.check('thin-content', () =>
    report('thin', 'Empty or thin content', 'low',
      docs.filter((d) => d.words.length < thinWords).map((d) => ({ url: d.item.link, note: `${d.words.length} words` })),
      `Fewer than ${thinWords} words. Landing and utility pages may be fine.`, 'Expand, merge or leave if intentional.', 'medium'));

  await scan.check('duplicates', () => {
    const sets = docs.map((d) => shingles(d.words));
    const hits: { url: string; note: string }[] = [];
    for (let i = 0; i < docs.length; i++) {
      for (let j = i + 1; j < docs.length; j++) {
        const score = similarity(sets[i]!, sets[j]!);
        if (score >= 0.8) hits.push({ url: docs[i]!.item.link, note: `${Math.round(score * 100)}% like ${docs[j]!.item.link}` });
      }
    }
    report('duplicate', 'Near-duplicate content', 'medium', hits,
      'Very similar text appears in more than one place.', 'Merge, rewrite or set a canonical URL.');
  });

  await scan.check('stale', () => {
    const cutoff = Date.now() - staleDays * 86_400_000;
    report('stale', 'Content not updated recently', 'info',
      docs.filter((d) => Date.parse(`${d.item.modified_gmt}Z`) < cutoff).map((d) => ({ url: d.item.link, note: d.item.modified_gmt })),
      `Not modified for over ${staleDays} days.`, 'Review for accuracy.', 'low');
  });

  await scan.check('headings', () =>
    report('headings', 'Heading hierarchy issues', 'low',
      docs.flatMap((d) => {
        const problems = headingProblems(d.root);
        return problems.length ? [{ url: d.item.link, note: problems.join('; ') }] : [];
      }),
      'Skipped or repeated levels make pages harder to navigate with assistive technology.', 'Use headings in order.'));

  await scan.check('image-alt', () => {
    // An empty alt="" marks a decorative image, so only a missing attribute counts.
    report('image-alt', 'Images without an alt attribute', 'medium',
      docs.flatMap((d) => {
        const n = d.root.querySelectorAll('img').filter((i) => !i.hasAttribute('alt')).length;
        return n ? [{ url: d.item.link, note: `${n} image(s)` }] : [];
      }),
      'Screen readers cannot describe these images.', 'Add alt text, or alt="" for decorative images.');
  });
  await scan.check('media-alt', async () => {
    const media = (await wp.media()).items.filter((m) => m.mime_type.startsWith('image/') && !m.alt_text.trim());
    report('media-alt', 'Media library images without alt text', 'low', media.map((m) => ({ url: m.source_url })),
      'New insertions of these images will have no alt text.', 'Fill in alt text in the media library.', 'medium');
  });

  await scan.check('page-metadata', async () => {
    const missing = { description: [] as { url: string }[], canonical: [] as { url: string }[], schema: [] as { url: string }[], title: [] as { url: string }[] };
    for (const { item } of docs.slice(0, maxPages)) {
      if (new URL(item.link).origin !== wp.baseUrl.origin) continue;
      const response = await wp.page(item.link);
      if (response.status !== 200) continue;
      const root = parse(response.body);
      const url = item.link;
      if (!root.querySelector('title')?.text.trim()) missing.title.push({ url });
      if (!root.querySelector('meta[name="description"]')?.getAttribute('content')?.trim()) missing.description.push({ url });
      if (!root.querySelector('link[rel="canonical"]')) missing.canonical.push({ url });
      if (!root.querySelector('script[type="application/ld+json"]') && !root.querySelector('[itemtype]')) missing.schema.push({ url });
    }
    report('page-title', 'Pages without a <title>', 'medium', missing.title, 'Search results need a title.', 'Fix the theme or SEO plugin.');
    report('meta-description', 'Missing meta descriptions', 'low', missing.description,
      'Search engines will pick their own snippet.', 'Write descriptions with an SEO plugin.');
    report('canonical', 'Missing canonical links', 'low', missing.canonical, 'Duplicate URLs may be indexed.', 'Add canonical tags.');
    report('structured-data', 'No structured data', 'info', missing.schema, 'Rich results are unavailable.', 'Add schema markup.', 'medium');
  });

  await scan.check('broken-links', async () => {
    const links = new Map<string, Set<string>>();
    for (const d of docs) {
      for (const el of d.root.querySelectorAll('a[href], img[src]')) {
        const href = el.getAttribute('href') ?? el.getAttribute('src')!;
        const target = URL.parse(href.replaceAll('&amp;', '&'), d.item.link);
        if (!target || !['http:', 'https:'].includes(target.protocol)) continue;
        target.hash = '';
        (links.get(target.href) ?? links.set(target.href, new Set()).get(target.href)!).add(d.item.link);
      }
    }
    const checked = [...links].slice(0, maxLinks);
    const broken: { url: string; note: string }[] = [];
    let unverified = 0;
    await Promise.all(checked.map(async ([url, sources]) => {
      try {
        let response = await wp.http.request(url, { method: 'HEAD' });
        if (response.status >= 400) response = await wp.http.request(url);
        if (response.status === 404 || response.status === 410) {
          broken.push({ url, note: `HTTP ${response.status}, linked from ${[...sources].join(', ')}` });
        } else if (response.status >= 400) unverified++;
      } catch {
        unverified++;
      }
    }));
    report('broken-links', 'Broken links', 'medium', broken, 'Targets no longer exist.', 'Update or remove the links.');
    if (unverified) scan.skip('unverified-links', `${unverified} link(s) could not be verified (blocked, errored or private address)`);
    if (links.size > checked.length) scan.skip('remaining-links', `${links.size - checked.length} link(s) beyond the limit of ${maxLinks}`);
  });

  scan.skip('readability-and-grammar', 'Not implemented; ask your coding agent to review specific pages');
  return scan.result();
}

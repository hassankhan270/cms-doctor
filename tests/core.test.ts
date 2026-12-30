import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { HttpClient, isPrivateAddress, Scan, buildReport, toMarkdown, toFixPlan, toPdf } from '../packages/core/dist/index.js';
import { compareVersions, inRange, matchAdvisories, parseLockfile, phpEndOfSupport, scanCode } from '../packages/security-agent/dist/index.js';
import { blocksAll, headingProblems, readingStats, shingles, similarity } from '../packages/content-agent/dist/index.js';
import { parse } from 'node-html-parser';

const finding = (ruleId: string, severity: 'low' | 'high') => ({
  ruleId, severity, title: 'T <script>', description: 'D', affected: ['https://x.test/'],
  detectionMethod: 'm', remediation: 'r', validation: 'v',
});

describe('findings', () => {
  it('orders by severity, keeps stable ids and records skipped checks', async () => {
    const scan = new Scan('security');
    await scan.check('a', () => scan.add(finding('low', 'low')));
    await scan.check('b', () => scan.add(finding('high', 'high')));
    await scan.check('c', () => { throw new Error('boom'); });
    const report = buildReport('https://x.test/', [scan.result()]);
    expect(report.findings.map((f) => f.ruleId)).toEqual(['high', 'low']);
    expect(report.summary).toMatchObject({ high: 1, low: 1 });
    const again = new Scan('security');
    again.add(finding('high', 'high'));
    expect(again.result().findings[0]!.id).toBe(report.findings[0]!.id);
    const markdown = toMarkdown(report);
    expect(markdown).toContain('security/c: boom');
    expect(markdown).not.toContain('<script>');
    expect(toFixPlan(report)).toContain('Nothing has been changed');
    expect((await toPdf(report)).subarray(0, 5).toString()).toBe('%PDF-');
  });
});

describe('request guard', () => {
  it('recognises private addresses', () => {
    for (const a of ['127.0.0.1', '10.1.2.3', '169.254.169.254', '192.168.1.1', '::1', '::ffff:127.0.0.1', 'fd00::1']) {
      expect(isPrivateAddress(a), a).toBe(true);
    }
    expect(isPrivateAddress('93.184.216.34')).toBe(false);
  });
  it('refuses untrusted private targets, by literal or by name', async () => {
    const http = new HttpClient({ trustedOrigin: 'https://site.test' });
    await expect(http.request('http://127.0.0.1:1/')).rejects.toThrow(/non-public/);
    await expect(http.request('http://[::1]:1/')).rejects.toThrow(/non-public/);
    await expect(http.request('http://localhost:1/')).rejects.toThrow(/non-public/);
    await expect(http.request('file:///etc/passwd')).rejects.toThrow(/protocol/);
  });
});

describe('versions and advisories', () => {
  it('compares versions', () => {
    expect(compareVersions('2.10', '2.9')).toBe(1);
    expect(compareVersions('1.0', '1.0.0')).toBe(0);
    expect(compareVersions('1.0-rc1', '1.0')).toBe(-1);
  });
  it('matches exact slug and range only', () => {
    const range = { from_version: '*', from_inclusive: true, to_version: '2.0', to_inclusive: false };
    expect(inRange('1.9.9', range)).toBe(true);
    expect(inRange('2.0', range)).toBe(false);
    const feed = [{ id: '1', title: 't', software: [{ type: 'plugin', slug: 'a', affected_versions: { r: range } }] }];
    expect(matchAdvisories(feed, 'plugin', 'a', '1.0')).toHaveLength(1);
    expect(matchAdvisories(feed, 'theme', 'a', '1.0')).toHaveLength(0);
    expect(matchAdvisories(feed, 'plugin', 'a', '2.1')).toHaveLength(0);
  });
});

describe('content heuristics', () => {
  it('finds heading problems and similar text', () => {
    expect(headingProblems(parse('<h2>a</h2><h4>b</h4>'))).toEqual(['H2 followed by H4']);
    expect(headingProblems(parse('<h2>a</h2><h3>b</h3>'))).toEqual([]);
    const words = 'one two three four five six seven'.split(' ');
    expect(similarity(shingles(words), shingles(words))).toBe(1);
    expect(similarity(shingles(words), shingles([...words].reverse()))).toBe(0);
  });
});

describe('stricter checks', () => {
  it('finds risky source lines without recording secrets', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'code-'));
    const key = 'AKIA' + 'ABCDEFGHIJKLMNOP';
    await writeFile(join(dir, 'bad.php'), [
      '<?php',
      'eval(base64_decode($x));',
      'echo $_GET["q"];',
      '$wpdb->query("DELETE FROM t WHERE id = $id");',
      `$k = "${key}";`,
    ].join('\n'));
    await writeFile(join(dir, 'good.php'), '<?php\n$wpdb->get_var("SELECT 1 FROM {$wpdb->posts}");\ncurl_exec($c); $db->exec($s);\n');
    const result = await scanCode({ sourceDir: dir });
    await rm(dir, { recursive: true, force: true });
    expect(result.findings.map((f) => f.ruleId).sort()).toEqual(
      ['code.eval', 'code.hardcoded-secret', 'code.obfuscated-eval', 'code.reflected-output', 'code.sql-interpolation'],
    );
    expect(result.findings.flatMap((f) => f.affected).some((a) => a.startsWith('good.php'))).toBe(false);
    expect(JSON.stringify(result)).not.toContain(key);
  });

  it('says so when the code scan did not run', async () => {
    expect((await scanCode()).checks).toMatchObject([{ id: 'source-code', status: 'skipped' }]);
  });

  it('parses lockfiles, robots.txt, PHP support and reading ease', () => {
    expect(parseLockfile('composer.lock', '{"packages":[{"name":"a/b","version":"v1.2.0"}]}')).toEqual([{ ecosystem: 'Packagist', name: 'a/b', version: '1.2.0' }]);
    expect(parseLockfile('package-lock.json', '{"packages":{"":{},"node_modules/x/node_modules/@s/y":{"version":"2.0.0"}}}')).toEqual([{ ecosystem: 'npm', name: '@s/y', version: '2.0.0' }]);
    expect(blocksAll('User-agent: *\nDisallow: /')).toBe(true);
    expect(blocksAll('User-agent: BadBot\nDisallow: /\n\nUser-agent: *\nDisallow: /wp-admin/')).toBe(false);
    expect(phpEndOfSupport('8.1.2', Date.parse('2026-06-01'))).toBe('2025-12-31');
    expect(phpEndOfSupport('8.4.1', Date.parse('2026-06-01'))).toBeUndefined();
    expect(readingStats('The cat sat. The dog ran.').ease).toBeGreaterThan(90);
  });
});

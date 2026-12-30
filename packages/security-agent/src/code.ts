import { readdir, readFile, stat } from 'node:fs/promises';
import { basename, extname, join, relative } from 'node:path';
import { Scan, type ScanResult, type Severity } from '@cms-guardian/core';

export interface CodeOptions {
  /** Local folder to read, usually wp-content. Files are only read. */
  sourceDir?: string;
  /** Sends dependency names and versions to api.osv.dev. Off unless asked for. */
  osv?: boolean;
  maxFiles?: number;
}

export interface Dependency {
  ecosystem: 'Packagist' | 'npm';
  name: string;
  version: string;
}

interface Rule {
  id: string;
  title: string;
  severity: Severity;
  description: string;
  remediation: string;
  pattern: RegExp;
  /** Applies to PHP files only; otherwise to every text file read. */
  php?: boolean;
}

const RULES: Rule[] = [
  { id: 'obfuscated-eval', title: 'Obfuscated code is executed', severity: 'critical', php: true,
    pattern: /\b(eval|assert)\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/i,
    description: 'This is a common shape of injected malware.', remediation: 'Compare with a clean copy of the component and remove the file or line.' },
  { id: 'eval', title: 'eval() is used', severity: 'medium', php: true, pattern: /(?<![\w>:$])eval\s*\(/,
    description: 'Executing strings as PHP is unsafe if any input reaches it.', remediation: 'Replace eval() with explicit code.' },
  { id: 'command-execution', title: 'System commands are executed', severity: 'medium', php: true,
    pattern: /(?<![\w>:$])(?<!function )(shell_exec|exec|system|passthru|proc_open|popen)\s*\(/,
    description: 'Command execution is dangerous if input reaches it.', remediation: 'Remove it, or escape every argument.' },
  { id: 'unsafe-unserialize', title: 'Request data is unserialized', severity: 'high', php: true,
    pattern: /\bunserialize\s*\([^;]*\$_(GET|POST|REQUEST|COOKIE)/,
    description: 'This allows PHP object injection.', remediation: 'Use json_decode() instead.' },
  { id: 'reflected-output', title: 'Request data is printed without escaping', severity: 'high', php: true,
    pattern: /\b(echo|print)\s+\$_(GET|POST|REQUEST|COOKIE|SERVER)\b/,
    description: 'This allows cross-site scripting.', remediation: 'Escape with esc_html(), esc_attr() or esc_url().' },
  { id: 'file-inclusion', title: 'A request chooses which file is included', severity: 'critical', php: true,
    pattern: /\b(include|require)(_once)?\b[^;]*\$_(GET|POST|REQUEST|COOKIE)/,
    description: 'Attackers may load arbitrary files.', remediation: 'Map input to a fixed list of files.' },
  { id: 'sql-interpolation', title: 'SQL is built with variables', severity: 'high', php: true,
    pattern: /\$wpdb->(query|get_results|get_var|get_row|get_col)\s*\(\s*"[^"]*(?<!\{)\$(?!wpdb->)[A-Za-z_]/,
    description: 'Variables inside SQL allow injection unless already sanitised.', remediation: 'Use $wpdb->prepare().' },
  { id: 'hardcoded-secret', title: 'A secret is stored in the source', severity: 'high',
    pattern: /AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----|sk_live_[0-9A-Za-z]{20,}|AIza[0-9A-Za-z_-]{35}/,
    description: 'Anyone with the code can use it. The value is not recorded in this report.', remediation: 'Rotate it and load it from the environment.' },
];

const EXTENSIONS = new Set(['.php', '.phtml', '.inc', '.js', '.ts', '.json', '.yml', '.yaml', '.env', '.pem', '.key']);
const IGNORED = new Set(['node_modules', 'vendor', '.git', 'wp-admin', 'wp-includes']);
const MAX_BYTES = 1024 * 1024;

export function parseLockfile(name: string, text: string): Dependency[] {
  const data = JSON.parse(text);
  if (name === 'composer.lock') {
    return [...(data.packages ?? []), ...(data['packages-dev'] ?? [])].map((p: any) => ({
      ecosystem: 'Packagist' as const, name: String(p.name), version: String(p.version).replace(/^v/, ''),
    }));
  }
  return Object.entries<any>(data.packages ?? {}).flatMap(([path, p]) => {
    const at = path.lastIndexOf('node_modules/');
    return at < 0 || !p.version ? [] : [{ ecosystem: 'npm' as const, name: path.slice(at + 13), version: String(p.version) }];
  });
}

async function queryOsv(deps: Dependency[]): Promise<{ dep: Dependency; ids: string[] }[]> {
  const hits: { dep: Dependency; ids: string[] }[] = [];
  for (let i = 0; i < deps.length; i += 500) {
    const chunk = deps.slice(i, i + 500);
    const response = await fetch('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ queries: chunk.map((d) => ({ version: d.version, package: { name: d.name, ecosystem: d.ecosystem } })) }),
      signal: AbortSignal.timeout(30_000),
    });
    if (!response.ok) throw new Error(`OSV returned HTTP ${response.status}`);
    const { results } = (await response.json()) as { results: { vulns?: { id: string }[] }[] };
    results.forEach((r, j) => {
      if (r.vulns?.length) hits.push({ dep: chunk[j]!, ids: r.vulns.map((v) => v.id) });
    });
  }
  return hits;
}

export async function scanCode(options: CodeOptions = {}): Promise<ScanResult> {
  const scan = new Scan('code');
  const root = options.sourceDir;
  if (!root) {
    scan.skip('source-code', 'No local source folder given (--source)');
    return scan.result();
  }
  const maxFiles = options.maxFiles ?? 5000;
  const hits = new Map<Rule, string[]>();
  const deps = new Map<string, Dependency>();
  let read = 0;
  let skipped = 0;

  // Symbolic links are neither files nor directories here, so the walk cannot leave the folder.
  const walk = async (dir: string): Promise<void> => {
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!IGNORED.has(entry.name)) await walk(path);
        continue;
      }
      if (!entry.isFile()) continue;
      const lockfile = entry.name === 'composer.lock' || entry.name === 'package-lock.json';
      const extension = entry.name === '.env' ? '.env' : extname(entry.name).toLowerCase();
      if (!lockfile && (!EXTENSIONS.has(extension) || /\.min\.js$/.test(entry.name))) continue;
      if (read >= maxFiles || (!lockfile && (await stat(path)).size > MAX_BYTES)) {
        skipped++;
        continue;
      }
      read++;
      const text = await readFile(path, 'utf8');
      const name = relative(root, path);
      if (lockfile) {
        try {
          for (const d of parseLockfile(basename(path), text)) deps.set(`${d.ecosystem}:${d.name}@${d.version}`, d);
        } catch {
          scan.skip('lockfile', `Could not parse ${name}`);
        }
        continue;
      }
      const php = ['.php', '.phtml', '.inc'].includes(extension);
      text.split('\n').forEach((line, i) => {
        if (line.length > 2000 || /^\s*(\/\/|\*|#|\/\*)/.test(line)) return;
        for (const rule of RULES) {
          if (rule.php && !php) continue;
          if (rule.pattern.test(line)) (hits.get(rule) ?? hits.set(rule, []).get(rule)!).push(`${name}:${i + 1}`);
        }
      });
    }
  };

  await scan.check('source-code', async () => {
    await walk(root);
    if (!read) throw new Error('No readable source files found');
    for (const [rule, places] of hits) {
      scan.add({
        ruleId: `code.${rule.id}`, title: rule.title, severity: rule.severity, confidence: 'medium',
        description: rule.description, affected: places, evidence: places, remediation: rule.remediation,
        detectionMethod: 'Line pattern match in local source (no data-flow analysis)', validation: 'Re-run the code scan.',
      });
    }
  });
  if (skipped) scan.skip('remaining-files', `${skipped} file(s) over the size or count limit`);

  if (!deps.size) scan.skip('dependencies', 'No composer.lock or package-lock.json found');
  else if (!options.osv) scan.skip('dependencies', `${deps.size} dependencies not checked: use --osv to query api.osv.dev`);
  else {
    await scan.check('dependencies', async () => {
      for (const { dep, ids } of await queryOsv([...deps.values()])) {
        scan.add({
          ruleId: 'code.vulnerable-dependency', title: `Vulnerable dependency: ${dep.name} ${dep.version}`, severity: 'high',
          description: `${ids.length} advisory record(s) apply. Severity is not scored here.`,
          affected: [`${dep.ecosystem}:${dep.name}@${dep.version}`], evidence: ids.map((id) => `https://osv.dev/${id}`),
          detectionMethod: 'Exact version query to OSV', remediation: 'Update to a fixed version.', validation: 'Re-run the code scan.',
        });
      }
    });
  }
  return scan.result();
}

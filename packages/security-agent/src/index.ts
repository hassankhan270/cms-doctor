import { Scan, type ScanResult, type Severity } from '@cms-guardian/core';
import type { Diagnostics, WordPressAdapter } from '@cms-guardian/wordpress-adapter';
import { hardeningChecks, phpEndOfSupport } from './hardening.js';
import { cvssSeverity, loadFeed, matchAdvisories } from './vulnerabilities.js';

export * from './vulnerabilities.js';
export * from './code.js';
export { phpEndOfSupport } from './hardening.js';

const HEADERS: [header: string, severity: Severity, purpose: string][] = [
  ['strict-transport-security', 'medium', 'forces browsers to use HTTPS'],
  ['content-security-policy', 'low', 'limits what injected scripts can do'],
  ['x-content-type-options', 'low', 'stops MIME type sniffing'],
  ['referrer-policy', 'info', 'controls what URL data leaks to other sites'],
];

/** Signatures confirm the file type. File contents are never kept or reported. */
const EXPOSED_FILES: [path: string, signature: RegExp, severity: Severity][] = [
  ['.env', /^[A-Z][A-Z0-9_]*=/m, 'critical'],
  ['wp-config.php.bak', /DB_PASSWORD/, 'critical'],
  ['wp-config.php~', /DB_PASSWORD/, 'critical'],
  ['wp-content/debug.log', /PHP (Notice|Warning|Fatal|Deprecated)/, 'high'],
  ['.git/HEAD', /^ref: refs\//, 'high'],
  ['wp-config.php.save', /DB_PASSWORD/, 'critical'],
  ['wp-config.php.old', /DB_PASSWORD/, 'critical'],
  ['.wp-config.php.swp', /^b0VIM|DB_PASSWORD/, 'critical'],
  ['backup.sql', /^(-- (MySQL|MariaDB)|CREATE TABLE|INSERT INTO)/m, 'critical'],
  ['database.sql', /^(-- (MySQL|MariaDB)|CREATE TABLE|INSERT INTO)/m, 'critical'],
  ['backup.zip', /^PK\x03\x04/, 'critical'],
  ['phpinfo.php', /<title>(PHP [\d.]+ - )?phpinfo\(\)/, 'high'],
  ['readme.html', /<title>WordPress/, 'info'],
];

export async function scanSecurity(wp: WordPressAdapter, options: { vulnFeed?: string } = {}): Promise<ScanResult> {
  const scan = new Scan('security');
  const base = wp.baseUrl.href;
  const https = wp.baseUrl.protocol === 'https:';

  await scan.check('https', async () => {
    if (!https) {
      scan.add({
        ruleId: 'security.no-https', title: 'Site is served over plain HTTP', severity: 'high', affected: [base],
        description: 'Traffic, including logins, can be read or altered in transit.',
        detectionMethod: 'Configured site URL', remediation: 'Install a TLS certificate and serve the site over HTTPS.',
        validation: 'The https:// URL loads without certificate errors.',
      });
      return;
    }
    const plain = base.replace(/^https:/, 'http:');
    const response = await wp.http.request(plain, { maxRedirects: 0 });
    if (!String(response.headers.location ?? '').startsWith('https://')) {
      scan.add({
        ruleId: 'security.no-https-redirect', title: 'HTTP is not redirected to HTTPS', severity: 'medium', affected: [plain],
        description: 'Visitors using the http:// address stay unencrypted.',
        evidence: [`HTTP ${response.status} with no https Location header`], detectionMethod: 'GET over http',
        remediation: 'Redirect all HTTP requests to HTTPS with a 301.', validation: 'The http:// URL returns 301 to https://.',
      });
    }
  });

  await scan.check('security-headers', async () => {
    const home = await wp.page(base);
    for (const [header, severity, purpose] of HEADERS) {
      if (header === 'strict-transport-security' && !https) continue;
      if (home.headers[header]) continue;
      scan.add({
        ruleId: `security.header.${header}`, title: `Missing ${header} header`, severity, affected: [base],
        description: `This header ${purpose}.`, detectionMethod: 'Response headers of the home page',
        remediation: `Set ${header} in the web server, CDN or a security plugin. Test before enforcing.`,
        validation: `The home page response includes ${header}.`,
      });
    }
    const csp = String(home.headers['content-security-policy'] ?? '');
    if (!home.headers['x-frame-options'] && !csp.includes('frame-ancestors')) {
      scan.add({
        ruleId: 'security.clickjacking', title: 'No clickjacking protection', severity: 'low', affected: [base],
        description: 'Other sites can embed this page in a frame.', detectionMethod: 'Response headers of the home page',
        remediation: "Set X-Frame-Options: SAMEORIGIN or CSP frame-ancestors 'self'.",
        validation: 'The response includes one of those headers.',
      });
    }
  });

  await scan.check('exposed-files', async () => {
    for (const [path, signature, severity] of EXPOSED_FILES) {
      const response = await wp.http.request(wp.url(path), { maxRedirects: 0 });
      if (response.status !== 200 || !signature.test(response.body)) continue;
      scan.add({
        ruleId: 'security.exposed-file', title: severity === 'info' ? `Default file is publicly readable: ${path}` : `Sensitive file is publicly readable: ${path}`, severity,
        affected: [wp.url(path)], description: 'Anyone can download this file.',
        evidence: ['HTTP 200 and content matches the expected file type (content not recorded)'],
        detectionMethod: 'Anonymous GET',
        remediation: severity === 'info' ? 'Delete the file or block it in the web server.' : 'Remove the file or block it in the web server, then rotate any credentials it held.',
        validation: 'The URL returns 403 or 404.',
      });
    }
  });

  await hardeningChecks(scan, wp);

  await scan.check('directory-listing', async () => {
    const url = wp.url('wp-content/uploads/');
    const response = await wp.http.request(url, { maxRedirects: 0 });
    if (response.status === 200 && /<title>Index of \//i.test(response.body)) {
      scan.add({
        ruleId: 'security.directory-listing', title: 'Directory listing is enabled', severity: 'medium', affected: [url],
        description: 'Visitors can browse uploaded files.', detectionMethod: 'Anonymous GET',
        remediation: 'Disable directory indexes in the web server.', validation: 'The URL no longer lists files.',
      });
    }
  });

  await scan.check('xmlrpc', async () => {
    const url = wp.url('xmlrpc.php');
    const response = await wp.http.request(url, { maxRedirects: 0 });
    if (/XML-RPC server accepts POST requests only/i.test(response.body)) {
      scan.add({
        ruleId: 'security.xmlrpc', title: 'XML-RPC endpoint is reachable', severity: 'low', affected: [url],
        description: 'It is a common target for password guessing and pingback abuse.',
        detectionMethod: 'Anonymous GET', remediation: 'Block xmlrpc.php if no client or service needs it.',
        validation: 'The URL returns 403 or 404.',
      });
    }
  });

  await scan.check('user-enumeration', async () => {
    const response = await wp.http.request(wp.restUrl('/wp/v2/users'));
    if (response.status !== 200) return;
    const users = JSON.parse(response.body) as { slug: string }[];
    if (users.length) {
      scan.add({
        ruleId: 'security.user-enumeration', title: 'Author usernames are publicly listable', severity: 'low',
        affected: [wp.restUrl('/wp/v2/users')], description: 'Listed slugs help attackers target logins.',
        evidence: [`${users.length} user slug(s) returned to an anonymous request`], detectionMethod: 'Anonymous REST request',
        remediation: 'Restrict the users endpoint to authenticated requests.', validation: 'An anonymous request returns 401 or 403.',
      });
    }
  });

  await scan.check('version-disclosure', async () => {
    const home = await wp.page(base);
    const match = home.body.match(/<meta name="generator" content="WordPress ([\d.]+)/i);
    if (match) {
      scan.add({
        ruleId: 'security.version-disclosure', title: 'WordPress version is advertised', severity: 'info', affected: [base],
        description: 'This eases targeting. Hiding it is no substitute for updating.',
        evidence: [`generator meta tag: ${match[1]}`], detectionMethod: 'Home page HTML',
        remediation: 'Remove the generator tag.', validation: 'The tag is absent.', automatable: true,
      });
    }
  });

  await scan.check('integration-privileges', async () => {
    const user = await wp.currentUser();
    if (user.roles?.includes('administrator')) {
      scan.add({
        ruleId: 'security.integration-admin', title: 'Integration account is an administrator', severity: 'low',
        affected: [`user:${user.id}`],
        description: 'A leaked application password would give full control of the site.',
        detectionMethod: 'users/me', remediation: 'Use a dedicated role with only the capabilities the scans need.',
        validation: 'users/me shows the narrower role.',
      });
    }
  });

  await scan.check('administrator-count', async () => {
    const admins = await wp.administrators();
    if (admins.total > 3) {
      scan.add({
        ruleId: 'security.many-admins', title: `${admins.total} administrator accounts`, severity: 'low',
        affected: admins.items.map((u) => `user:${u.id}`), description: 'Each one is a path to full control.',
        detectionMethod: 'Users REST endpoint', remediation: 'Review and downgrade accounts that do not need admin.',
        validation: 'Administrator count matches who actually needs it.',
      });
    }
  });

  let diagnostics: Diagnostics | undefined;
  try {
    diagnostics = await wp.diagnostics();
  } catch (error) {
    scan.skip('environment', `Companion plugin unavailable: ${(error as Error).message}`);
  }
  if (diagnostics) {
    const d = diagnostics;
    await scan.check('environment', () => {
      const common = { detectionMethod: 'CMS Guardian companion plugin' };
      if (d.coreUpdate) {
        scan.add({
          ...common, ruleId: 'security.core-update', title: `WordPress update available: ${d.coreUpdate}`, severity: 'medium',
          affected: [`wordpress@${d.wordpressVersion}`], description: 'An update is pending. This alone does not prove a vulnerability.',
          remediation: 'Back up, then update WordPress.', validation: 'No core update is offered.',
        });
      }
      for (const update of d.pluginUpdates) {
        scan.add({
          ...common, ruleId: 'security.plugin-update', title: `Plugin update available: ${update.plugin}`, severity: 'low',
          affected: [update.plugin], description: `Version ${update.newVersion} is offered. This alone does not prove a vulnerability.`,
          remediation: 'Back up, review the changelog, then update.', validation: 'No update is offered for the plugin.',
        });
      }
      if (d.debugDisplay && d.debug) {
        scan.add({
          ...common, ruleId: 'security.debug-display', title: 'PHP errors are displayed to visitors', severity: 'medium',
          affected: [base], description: 'WP_DEBUG and WP_DEBUG_DISPLAY are on.',
          remediation: 'Turn off WP_DEBUG_DISPLAY in wp-config.php.', validation: 'Diagnostics report debugDisplay false.',
        });
      }
      const ended = phpEndOfSupport(d.phpVersion);
      if (ended) {
        scan.add({
          ...common, ruleId: 'security.php-unsupported', title: `PHP ${d.phpVersion} no longer receives security fixes`, severity: 'high',
          affected: [`php@${d.phpVersion}`], description: `Support ended on ${ended}. Some hosts backport fixes, so confirm with yours.`,
          remediation: 'Test the site on a supported PHP version, then upgrade.', validation: 'Diagnostics report a supported version.',
        });
      }
      if (d.database?.defaultPrefix) {
        scan.add({
          ...common, ruleId: 'security.default-table-prefix', title: 'Default database table prefix', severity: 'info', affected: [base],
          description: 'A minor aid to generic SQL injection. Changing it on a live site is risky.',
          remediation: 'Use a custom prefix on new installs.', validation: 'Diagnostics report a custom prefix.',
        });
      }
      if (!d.fileEditingDisabled) {
        scan.add({
          ...common, ruleId: 'security.file-editor', title: 'Dashboard file editor is enabled', severity: 'low',
          affected: [base], description: 'A stolen admin session can edit PHP from the dashboard.',
          remediation: "Define DISALLOW_FILE_EDIT as true in wp-config.php.", validation: 'Diagnostics report it disabled.',
        });
      }
    });
  }

  let inventory: { type: 'plugin' | 'theme' | 'core'; slug: string; version: string }[] = [];
  await scan.check('plugin-inventory', async () => {
    const plugins = await wp.plugins();
    inventory.push(...plugins.map((p) => ({ type: 'plugin' as const, slug: p.plugin.split('/')[0]!, version: p.version })));
    const inactive = plugins.filter((p) => p.status === 'inactive');
    if (inactive.length) {
      scan.add({
        ruleId: 'security.inactive-plugins', title: `${inactive.length} inactive plugin(s) installed`, severity: 'info',
        affected: inactive.map((p) => `${p.name} ${p.version}`), description: 'Inactive code can still be reachable on disk.',
        detectionMethod: 'Plugins REST endpoint', remediation: 'Delete plugins you do not plan to use.',
        validation: 'They no longer appear in the plugin list.',
      });
    }
  });
  await scan.check('theme-inventory', async () => {
    const themes = await wp.themes();
    inventory.push(...themes.map((t) => ({ type: 'theme' as const, slug: t.stylesheet, version: t.version })));
  });
  if (diagnostics) inventory.push({ type: 'core', slug: 'wordpress', version: diagnostics.wordpressVersion });

  if (!options.vulnFeed) {
    scan.skip('known-vulnerabilities', 'No advisory feed given (--vuln-feed)');
  } else if (!inventory.length) {
    scan.skip('known-vulnerabilities', 'No component inventory available');
  } else {
    await scan.check('known-vulnerabilities', async () => {
      const advisories = await loadFeed(options.vulnFeed!);
      for (const item of inventory) {
        for (const { advisory, software } of matchAdvisories(advisories, item.type, item.slug, item.version)) {
          const patched = software.patched_versions?.join(', ');
          scan.add({
            ruleId: `security.vulnerability.${advisory.id}`, title: advisory.title,
            severity: cvssSeverity(advisory.cvss?.score), affected: [`${item.type}:${item.slug}@${item.version}`],
            description: 'The installed version is inside the range this advisory lists as affected.',
            evidence: advisory.references ?? [], detectionMethod: 'Exact version match against the advisory feed',
            remediation: patched ? `Update to ${patched} after a backup.` : 'No patched version listed; consider deactivating.',
            validation: 'The installed version is outside the affected range.',
          });
        }
      }
    });
  }

  return scan.result();
}

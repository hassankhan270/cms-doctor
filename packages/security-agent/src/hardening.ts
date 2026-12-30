import { connect as tlsConnect } from 'node:tls';
import type { Scan } from '@cms-guardian/core';
import type { WordPressAdapter } from '@cms-guardian/wordpress-adapter';
import { parse } from 'node-html-parser';

/** End of security support, from php.net/supported-versions. */
const PHP_SUPPORT_ENDS: Record<string, string> = {
  '7.4': '2022-11-28', '8.0': '2023-11-26', '8.1': '2025-12-31',
  '8.2': '2026-12-31', '8.3': '2027-12-31', '8.4': '2028-12-31',
};

export function phpEndOfSupport(version: string, now = Date.now()): string | undefined {
  const [major, minor] = version.split('.').map(Number);
  const end = PHP_SUPPORT_ENDS[`${major}.${minor}`] ?? (major! < 7 || (major === 7 && minor! < 4) ? '2021-12-06' : undefined);
  return end && Date.parse(`${end}T23:59:59Z`) < now ? end : undefined;
}

function certificateExpiry(url: URL): Promise<Date> {
  return new Promise((resolve, reject) => {
    const host = url.hostname.replace(/^\[|\]$/g, '');
    const socket = tlsConnect({ host, port: Number(url.port || 443), servername: host, rejectUnauthorized: false, timeout: 10_000 }, () => {
      const { valid_to } = socket.getPeerCertificate();
      socket.end();
      resolve(new Date(valid_to));
    });
    socket.on('timeout', () => socket.destroy(new Error('TLS connection timed out')));
    socket.on('error', reject);
  });
}

/** Stricter checks on top of the basic ones. All anonymous GET requests. */
export async function hardeningChecks(scan: Scan, wp: WordPressAdapter): Promise<void> {
  const base = wp.baseUrl.href;
  const https = wp.baseUrl.protocol === 'https:';

  await scan.check('tls-certificate', async () => {
    if (!https) return;
    const expires = await certificateExpiry(wp.baseUrl);
    const days = Math.floor((expires.getTime() - Date.now()) / 86_400_000);
    if (days >= 21) return;
    scan.add({
      ruleId: 'security.certificate-expiry', title: days < 0 ? 'TLS certificate has expired' : `TLS certificate expires in ${days} day(s)`,
      severity: days < 7 ? 'high' : 'medium', affected: [base], description: 'Browsers block sites with expired certificates.',
      evidence: [`Valid until ${expires.toISOString()}`], detectionMethod: 'TLS handshake',
      remediation: 'Renew the certificate and check automatic renewal.', validation: 'The certificate is valid for more than 21 days.',
    });
  });

  await scan.check('strict-headers', async () => {
    const { headers } = await wp.page(base);
    const add = (ruleId: string, title: string, severity: 'low' | 'info', description: string, evidence: string, remediation: string) =>
      scan.add({
        ruleId: `security.${ruleId}`, title, severity, description, affected: [base], evidence: [evidence], remediation,
        detectionMethod: 'Response headers of the home page', validation: 'Re-run the security scan.',
      });
    const hsts = String(headers['strict-transport-security'] ?? '');
    const maxAge = Number(hsts.match(/max-age=(\d+)/i)?.[1] ?? 0);
    if (https && hsts && maxAge < 15_552_000) {
      add('weak-hsts', 'HSTS lifetime is short', 'low', 'Browsers forget the HTTPS requirement quickly.', `max-age=${maxAge}`, 'Use max-age=31536000 once HTTPS is stable.');
    }
    const csp = String(headers['content-security-policy'] ?? '');
    const unsafe = csp.match(/'unsafe-(inline|eval)'/g);
    if (unsafe) {
      add('weak-csp', 'Content-Security-Policy allows unsafe code', 'low', 'This removes much of the protection.', [...new Set(unsafe)].join(' '), 'Use nonces or hashes.');
    }
    if (!headers['permissions-policy']) {
      add('header.permissions-policy', 'Missing permissions-policy header', 'info', 'This header restricts browser features such as camera access.', 'absent', 'Set permissions-policy for features the site does not use.');
    }
    const versions = ['server', 'x-powered-by'].map((h) => String(headers[h] ?? '')).filter((v) => /\d+\.\d+/.test(v));
    if (versions.length) {
      add('server-version', 'Server software versions are advertised', 'low', 'This eases targeting.', versions.join(', '), 'Turn off server tokens and expose_php.');
    }
    const weak = [headers['set-cookie'] ?? []].flat().filter((c) => !/;\s*httponly/i.test(c) || (https && !/;\s*secure/i.test(c)));
    if (weak.length) {
      // Names only: cookie values may be session secrets.
      add('cookie-flags', 'Cookies lack Secure or HttpOnly', 'low', 'They are easier to steal. Some cookies need script access on purpose.', weak.map((c) => c.split('=')[0]).join(', '), 'Set both flags where scripts do not need the cookie.');
    }
  });

  await scan.check('page-resources', async () => {
    const root = parse((await wp.page(base)).body);
    const urls = (selector: string, attribute: string) => root.querySelectorAll(selector).map((e) => e.getAttribute(attribute) ?? '');
    const insecure = [...urls('script[src], img[src], iframe[src]', 'src'), ...urls('link[rel="stylesheet"]', 'href')].filter((u) => u.startsWith('http://'));
    if (https && insecure.length) {
      scan.add({
        ruleId: 'security.mixed-content', title: 'Page loads resources over plain HTTP', severity: 'medium', affected: [base],
        description: 'They can be altered in transit, and browsers may block them.', evidence: insecure, detectionMethod: 'Home page HTML',
        remediation: 'Use https:// URLs.', validation: 'No http:// resources remain.',
      });
    }
    const unpinned = root.querySelectorAll('script[src]').filter((s) => {
      const target = URL.parse(s.getAttribute('src')!, base);
      return target && target.host !== wp.baseUrl.host && !s.hasAttribute('integrity');
    }).map((s) => s.getAttribute('src')!);
    if (unpinned.length) {
      scan.add({
        ruleId: 'security.no-sri', title: 'Third-party scripts without integrity checks', severity: 'info', affected: unpinned,
        description: 'A compromised provider could change them. Some providers cannot be pinned.', detectionMethod: 'Home page HTML',
        remediation: 'Self-host them or add an integrity attribute.', validation: 'Each has an integrity attribute or is self-hosted.',
      });
    }
  });

  await scan.check('author-archives', async () => {
    const url = `${base}?author=1`;
    const response = await wp.http.request(url, { maxRedirects: 0 });
    if (/\/author\/[^/]+\/?$/.test(String(response.headers.location ?? ''))) {
      scan.add({
        ruleId: 'security.author-enumeration', title: 'Author ID redirects reveal usernames', severity: 'low', affected: [url],
        description: 'Attackers can list login names by counting IDs.', detectionMethod: 'Anonymous GET of ?author=1',
        remediation: 'Block author ID queries or disable author archives.', validation: 'The URL no longer redirects to an author slug.',
      });
    }
  });

  await scan.check('open-registration', async () => {
    const url = wp.url('wp-login.php?action=register');
    const response = await wp.http.request(url, { maxRedirects: 0 });
    if (response.status === 200 && /id=["']registerform["']/.test(response.body)) {
      scan.add({
        ruleId: 'security.open-registration', title: 'Anyone can register an account', severity: 'low', affected: [url],
        description: 'This invites spam and widens what an attacker can reach.', detectionMethod: 'Anonymous GET',
        remediation: 'Disable registration unless the site needs it.', validation: 'The registration form is gone.',
      });
    }
  });
}

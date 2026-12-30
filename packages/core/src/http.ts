import { lookup as dnsLookup } from 'node:dns';
import { request as httpRequest, type IncomingHttpHeaders } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { BlockList, isIP, type LookupFunction } from 'node:net';
import { brotliDecompressSync, gunzipSync, inflateSync } from 'node:zlib';

const privateRanges = new BlockList();
for (const [net, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 3],
] as const) {
  privateRanges.addSubnet(net, prefix, 'ipv4');
}
privateRanges.addAddress('::', 'ipv6');
privateRanges.addAddress('::1', 'ipv6');
for (const [net, prefix] of [['fc00::', 7], ['fe80::', 10], ['ff00::', 8], ['64:ff9b::', 96]] as const) {
  privateRanges.addSubnet(net, prefix, 'ipv6');
}

export function isPrivateAddress(address: string): boolean {
  // BlockList matches IPv4-mapped IPv6 addresses against the IPv4 rules.
  return privateRanges.check(address, isIP(address) === 6 ? 'ipv6' : 'ipv4');
}

/** Resolves and validates in one step, so DNS cannot change between check and connect. */
const publicOnlyLookup: LookupFunction = (hostname, options, callback) => {
  dnsLookup(hostname, { ...options, all: true }, (error, addresses) => {
    if (error) return callback(error, '', 4);
    if (!addresses.length || addresses.some((a) => isPrivateAddress(a.address))) {
      return callback(new Error(`Refused non-public address for ${hostname}`), '', 4);
    }
    if (options.all) return (callback as (e: null, a: typeof addresses) => void)(null, addresses);
    callback(null, addresses[0]!.address, addresses[0]!.family);
  });
};

export interface HttpResponse {
  url: string;
  status: number;
  headers: IncomingHttpHeaders;
  body: string;
  transferBytes: number;
  decodedBytes: number;
  ttfbMs: number;
  totalMs: number;
  truncated: boolean;
  redirects: string[];
}

export interface RequestOptions {
  method?: 'GET' | 'HEAD';
  headers?: Record<string, string>;
  maxRedirects?: number;
}

export interface HttpClientOptions {
  /** The connected site. Only this origin may be private, and only it receives credentials. */
  trustedOrigin: string;
  authorization?: string;
  timeoutMs?: number;
  maxBytes?: number;
  maxConcurrent?: number;
}

/** Read-only client: it can only send GET and HEAD. */
export class HttpClient {
  private active = 0;
  private readonly queue: (() => void)[] = [];

  constructor(private readonly options: HttpClientOptions) {}

  async request(url: string, opts: RequestOptions & { auth?: boolean } = {}): Promise<HttpResponse> {
    let current = new URL(url);
    const redirects: string[] = [];
    for (;;) {
      const response = await this.withSlot(() => this.once(current, opts));
      const location = response.headers.location;
      if (response.status < 300 || response.status >= 400 || !location) return { ...response, redirects };
      if (redirects.length >= (opts.maxRedirects ?? 5)) return { ...response, redirects };
      current = new URL(location, current);
      redirects.push(current.href);
    }
  }

  private async withSlot<T>(run: () => Promise<T>): Promise<T> {
    const limit = this.options.maxConcurrent ?? 4;
    while (this.active >= limit) await new Promise<void>((resolve) => this.queue.push(resolve));
    this.active++;
    try {
      return await run();
    } finally {
      this.active--;
      this.queue.shift()?.();
    }
  }

  private once(url: URL, opts: RequestOptions & { auth?: boolean }): Promise<Omit<HttpResponse, 'redirects'>> {
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      return Promise.reject(new Error(`Unsupported protocol ${url.protocol}`));
    }
    const trusted = url.origin === this.options.trustedOrigin;
    const host = url.hostname.replace(/^\[|\]$/g, '');
    if (!trusted && isIP(host) && isPrivateAddress(host)) {
      return Promise.reject(new Error(`Refused non-public address ${host}`));
    }
    const headers: Record<string, string> = {
      'user-agent': 'CMSGuardian/0.1',
      'accept-encoding': 'br, gzip, deflate',
      ...opts.headers,
    };
    if (opts.auth && trusted && this.options.authorization) headers.authorization = this.options.authorization;

    const maxBytes = this.options.maxBytes ?? 5 * 1024 * 1024;
    const timeoutMs = this.options.timeoutMs ?? 15_000;
    const started = performance.now();

    return new Promise((resolve, reject) => {
      const send = url.protocol === 'https:' ? httpsRequest : httpRequest;
      const req = send(
        url,
        {
          method: opts.method ?? 'GET',
          headers,
          signal: AbortSignal.timeout(timeoutMs),
          ...(trusted ? {} : { lookup: publicOnlyLookup, agent: false }),
        },
        (res) => {
          const ttfbMs = Math.round(performance.now() - started);
          const chunks: Buffer[] = [];
          let size = 0;
          let truncated = false;
          const finish = () => {
            const raw = Buffer.concat(chunks);
            let decoded = raw;
            try {
              const limit = { maxOutputLength: maxBytes * 4 };
              const encoding = res.headers['content-encoding'];
              if (!truncated && raw.length) {
                if (encoding === 'br') decoded = brotliDecompressSync(raw, limit);
                else if (encoding === 'gzip') decoded = gunzipSync(raw, limit);
                else if (encoding === 'deflate') decoded = inflateSync(raw, limit);
              }
            } catch (error) {
              return reject(error);
            }
            resolve({
              url: url.href,
              status: res.statusCode ?? 0,
              headers: res.headers,
              body: decoded.toString('utf8'),
              transferBytes: size,
              decodedBytes: decoded.length,
              ttfbMs,
              totalMs: Math.round(performance.now() - started),
              truncated,
            });
          };
          res.on('data', (chunk: Buffer) => {
            size += chunk.length;
            if (size > maxBytes) {
              truncated = true;
              finish();
              res.destroy();
              return;
            }
            chunks.push(chunk);
          });
          res.on('end', () => {
            if (!truncated) finish();
          });
          res.on('error', reject);
        },
      );
      req.on('error', (error) => reject(new Error(`Request to ${url.origin}${url.pathname} failed: ${error.message}`)));
      req.end();
    });
  }
}

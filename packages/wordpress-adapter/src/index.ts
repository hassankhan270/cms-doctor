import { HttpClient, type HttpResponse } from '@cms-guardian/core';

export interface WordPressConfig {
  baseUrl: string;
  username: string;
  appPassword: string;
  allowInsecureLocalhost?: boolean;
}

export function configFromEnv(env: NodeJS.ProcessEnv = process.env): WordPressConfig {
  const missing = ['WP_BASE_URL', 'WP_USERNAME', 'WP_APP_PASSWORD'].filter((k) => !env[k]);
  if (missing.length) throw new Error(`Missing environment variables: ${missing.join(', ')}`);
  return {
    baseUrl: env.WP_BASE_URL!,
    username: env.WP_USERNAME!,
    appPassword: env.WP_APP_PASSWORD!,
    allowInsecureLocalhost: env.CMS_GUARDIAN_ALLOW_INSECURE_LOCALHOST === '1',
  };
}

export interface WpContent {
  id: number;
  type: string;
  link: string;
  modified_gmt: string;
  title: { rendered: string };
  content: { rendered: string };
}
export interface WpMedia {
  id: number;
  source_url: string;
  alt_text: string;
  mime_type: string;
  media_details?: { filesize?: number; width?: number; height?: number };
}
export interface WpPlugin {
  plugin: string;
  name: string;
  version: string;
  status: string;
}
export interface WpTheme {
  stylesheet: string;
  version: string;
  status: string;
}
export interface WpUser {
  id: number;
  name: string;
  roles?: string[];
  capabilities?: Record<string, boolean>;
}
export interface Diagnostics {
  wordpressVersion: string;
  coreUpdate: string | null;
  phpVersion: string;
  debug: boolean;
  debugDisplay: boolean;
  fileEditingDisabled: boolean;
  pluginUpdates: { plugin: string; newVersion: string }[];
  /** Sent by companion plugin 0.2.0 and later. */
  database?: {
    autoloadBytes: number;
    revisions: number;
    expiredTransients: number;
    objectCache: boolean;
    defaultPrefix: boolean;
  };
}

export interface Collection<T> {
  items: T[];
  total: number;
}

export class WordPressAdapter {
  readonly baseUrl: URL;
  readonly http: HttpClient;
  private readonly pages = new Map<string, Promise<HttpResponse>>();

  constructor(config: WordPressConfig) {
    const url = new URL(config.baseUrl);
    const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local && config.allowInsecureLocalhost)) {
      throw new Error('WP_BASE_URL must use https (http is allowed only for localhost with CMS_GUARDIAN_ALLOW_INSECURE_LOCALHOST=1)');
    }
    if (url.username || url.password) throw new Error('Do not put credentials in WP_BASE_URL');
    url.pathname = url.pathname.replace(/\/?$/, '/');
    url.search = '';
    url.hash = '';
    this.baseUrl = url;
    this.http = new HttpClient({
      trustedOrigin: url.origin,
      authorization: `Basic ${Buffer.from(`${config.username}:${config.appPassword}`).toString('base64')}`,
    });
  }

  url(path: string): string {
    return new URL(path.replace(/^\//, ''), this.baseUrl).href;
  }

  /** `?rest_route=` works with and without pretty permalinks. */
  restUrl(route: string, query: Record<string, string> = {}): string {
    return `${this.baseUrl.href}?${new URLSearchParams({ rest_route: route, ...query })}`;
  }

  /** Public page as an anonymous visitor sees it, cached so scanners share one fetch. */
  page(url: string): Promise<HttpResponse> {
    let pending = this.pages.get(url);
    if (!pending) {
      pending = this.http.request(url);
      this.pages.set(url, pending);
    }
    return pending;
  }

  private async get<T>(route: string, query: Record<string, string> = {}): Promise<{ data: T; response: HttpResponse }> {
    const response = await this.http.request(this.restUrl(route, query), { auth: true, maxRedirects: 0 });
    if (response.status !== 200) {
      const hint = response.status >= 300 && response.status < 400 ? ' (redirected: set WP_BASE_URL to the final address)' : '';
      throw new Error(`GET ${route} returned HTTP ${response.status}${hint}`);
    }
    try {
      return { data: JSON.parse(response.body) as T, response };
    } catch {
      throw new Error(`GET ${route} did not return JSON`);
    }
  }

  private async list<T>(route: string, query: Record<string, string> = {}, max = 200): Promise<Collection<T>> {
    const items: T[] = [];
    let total = 0;
    for (let page = 1; items.length < max; page++) {
      const { data, response } = await this.get<T[]>(route, { ...query, per_page: '50', page: String(page) });
      items.push(...data);
      total = Number(response.headers['x-wp-total'] ?? items.length);
      if (page >= Number(response.headers['x-wp-totalpages'] ?? 1)) break;
    }
    return { items: items.slice(0, max), total };
  }

  async siteInfo() {
    return (await this.get<{ name: string; url: string; namespaces: string[] }>('/')).data;
  }
  async currentUser(): Promise<WpUser> {
    return (await this.get<WpUser>('/wp/v2/users/me', { context: 'edit' })).data;
  }
  async content(max = 200): Promise<Collection<WpContent>> {
    const [posts, pages] = await Promise.all([
      this.list<WpContent>('/wp/v2/posts', {}, max),
      this.list<WpContent>('/wp/v2/pages', {}, max),
    ]);
    return { items: [...posts.items, ...pages.items], total: posts.total + pages.total };
  }
  media(max = 300) {
    return this.list<WpMedia>('/wp/v2/media', {}, max);
  }
  async plugins() {
    return (await this.get<WpPlugin[]>('/wp/v2/plugins')).data;
  }
  async themes() {
    return (await this.get<WpTheme[]>('/wp/v2/themes')).data;
  }
  administrators() {
    return this.list<WpUser>('/wp/v2/users', { roles: 'administrator', context: 'edit' });
  }
  /** Requires the companion plugin. */
  async diagnostics() {
    return (await this.get<Diagnostics>('/cms-guardian/v1/diagnostics')).data;
  }

  async testConnection() {
    const [site, user] = await Promise.all([this.siteInfo(), this.currentUser()]);
    return {
      connected: true,
      site: { name: site.name, url: this.baseUrl.href },
      user: { id: user.id, name: user.name, roles: user.roles ?? [] },
      capabilities: {
        plugins: Boolean(user.capabilities?.activate_plugins),
        themes: Boolean(user.capabilities?.switch_themes),
        users: Boolean(user.capabilities?.list_users),
        companionPlugin: site.namespaces.includes('cms-guardian/v1'),
      },
      checkedAt: new Date().toISOString(),
    };
  }
}
export * from './store.js';

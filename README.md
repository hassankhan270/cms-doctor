# CMS Guardian AI

Read-only security, performance and content audits for WordPress, available to AI coding agents over MCP.
The full vision is in [docs/product-specification.md](docs/product-specification.md).

## Status

First milestone (specification §16).

| Included | Not yet |
| --- | --- |
| WordPress connection over Application Passwords | Dashboard and HTTP API |
| Security, performance, SEO, content and local code scans | Applying fixes, approvals, rollback |
| MCP server, CLI, agent skills | Database query profiling |
| Companion diagnostics plugin | Grammar and spelling checks |
| Reports (PDF, Markdown, JSON), scan history, local audit log | Rankings and backlinks |
| | Strapi, Payload, Directus |

Optional scan checks are command flags:

```bash
node apps/cli/bundle/cli.js scan --all --pagespeed --source ./wp-content --osv
```

- `--pagespeed`: Core Web Vitals. Sends your home page address to Google.
- `--source <folder>`: source code scan.
- `--osv`: dependency check, with `--source`. Sends package names and versions to api.osv.dev.
- `--vuln-feed <file>`: known plugin and theme vulnerabilities.

No LLM is used by the scanners. Nothing here writes to your site, apart from the companion plugin recording its own request log.

## Quick start

Needs Node 22+. Once the package is published to npm, run this inside your project:

```bash
npx cms-guardian-ai install --agent cursor     # or: claude, codex
npx cms-guardian-ai connect wordpress
```

Then ask your agent: "Run a CMS Guardian AI audit on my WordPress website. Do not change anything."

**It is not published yet.** Until then, run it from this repository:

```bash
pnpm install && pnpm build
node apps/cli/bundle/cli.js install --agent cursor --dir /path/to/your/project
node apps/cli/bundle/cli.js connect wordpress --dir /path/to/your/project
```

## Publishing

```bash
npm login
cd apps/cli && pnpm publish --access public
```

## Layout

- `packages/core`: finding schema, prioritisation, reports, guarded HTTP client
- `packages/wordpress-adapter`: read-only WordPress REST access
- `packages/{security,performance,content}-agent`: scanners
- `apps/mcp-server`: MCP server
- `apps/cli`: the published `cms-guardian-ai` package (installer, connect, scan)
- `wordpress-plugin/`, `skills/`, `tests/`

## License

[MIT](LICENSE)

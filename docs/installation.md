# Installation

## 1. WordPress

1. Create a dedicated user for the integration.
2. Under **Users > Profile > Application Passwords**, create a password.
3. Optional: copy `wordpress-plugin/cms-guardian-connector` into `wp-content/plugins/` and activate it.

Role matters. Plugin and theme inventory, administrator count and companion diagnostics need an administrator.
A lower role also works; those checks are then reported as not performed. An administrator password gives
full control of the site if leaked, so revoke it when you are done auditing.

## 2. Install into your agent and connect

See the [README](../README.md#quick-start). `install` writes only inside your project:

| Agent | Files |
| --- | --- |
| Cursor | `.cursor/mcp.json`, `.cursor/rules/cms-guardian.mdc` |
| Claude Code | `.mcp.json`, `.claude/skills/` |
| Codex | `.codex/config.toml` (trusted projects only), `.agents/skills/` |
| Grok Build (experimental) | `.grok/config.toml`, `.grok/skills/` |

`connect` keeps the site address and username in `.cms-guardian/config.json`, and the password in
`~/.config/cms-guardian/credentials.json` (mode 600, not encrypted). The `WP_*` environment variables
override both. No credentials are written to agent configuration.

## Vulnerability data

Pass `scan --vuln-feed <file>` with a downloaded Wordfence Intelligence feed (JSON). Check Wordfence's current
access and licence terms. The parser follows the feed format as understood at the time of writing and has
not been verified against a live download. Without a feed, the vulnerability check is reported as not performed.

## Output

Reports go to `cms-guardian-reports/` in the project root and `audit.log` to `.cms-guardian/`. `CMS_GUARDIAN_DATA_DIR` moves both.
They describe your site's weaknesses, so keep them private.

# CMS Guardian AI

Read-only security, performance and content audits for WordPress, inside Claude Code, Cursor or Codex.

```bash
cd your-project
npx cms-guardian-ai install --agent cursor     # or: claude, codex
npx cms-guardian-ai connect wordpress
```

Then ask your agent: *"Run a CMS Guardian AI audit on my WordPress website. Do not change anything."*

`connect` asks for your site address, username and an Application Password
(WordPress admin > Users > Profile > Application Passwords). The password is not echoed and is stored
in `~/.config/cms-guardian/`, readable only by you, not encrypted.

Only audit sites you are allowed to test. The security scan requests files such as `.env` to see whether they are exposed.

Other commands: `doctor`, `scan --all`, `uninstall --agent <name>`, `--help`.
Grok Build (`--agent grok`) is experimental and untested.

MIT license.

/** Where each agent keeps its project configuration. */
export interface Agent {
  label: string;
  config: string;
  format: 'json' | 'toml';
  skills?: string;
  /** Extra keys for our server entry. */
  entry: Record<string, unknown>;
  next: string[];
  note?: string;
}

const WP_VARS = ['WP_BASE_URL', 'WP_USERNAME', 'WP_APP_PASSWORD'];

export const AGENTS: Record<string, Agent> = {
  cursor: {
    label: 'Cursor',
    config: '.cursor/mcp.json',
    format: 'json',
    entry: { type: 'stdio', env: { CMS_GUARDIAN_CONFIG: '${workspaceFolder}/.cms-guardian/config.json' } },
    next: ['Restart or reload Cursor.', 'Open Cursor Settings > Tools & MCP and confirm cms-guardian is enabled.'],
  },
  claude: {
    label: 'Claude Code',
    config: '.mcp.json',
    format: 'json',
    skills: '.claude/skills',
    entry: {},
    next: ['Restart Claude Code in this folder and approve the cms-guardian server.', 'Check it with /mcp.'],
  },
  codex: {
    label: 'Codex',
    config: '.codex/config.toml',
    format: 'toml',
    skills: '.agents/skills',
    entry: { env_vars: WP_VARS },
    next: ['Restart Codex in this folder and mark the project as trusted, or it ignores this config.'],
  },
  grok: {
    label: 'Grok Build',
    config: '.grok/config.toml',
    format: 'toml',
    skills: '.grok/skills',
    entry: {},
    next: ['Restart grok in this folder.'],
    note: 'Experimental: written from Grok Build documentation and not tested in Grok.',
  },
};

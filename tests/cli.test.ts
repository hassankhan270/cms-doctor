import { mkdir, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { parse } from '../apps/cli/node_modules/smol-toml/dist/index.js';
import { AGENTS } from '../apps/cli/dist/agents.js';
import { install, uninstall } from '../apps/cli/dist/install.js';
import { loadConfig, saveConnection } from '../packages/wordpress-adapter/dist/index.js';

let dir: string;
beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'cli-'));
});
afterEach(() => rm(dir, { recursive: true, force: true }));
const text = (path: string) => readFile(join(dir, path), 'utf8');

describe('installer', () => {
  it('merges, stays idempotent, and uninstalls only its own entry', async () => {
    await mkdir(join(dir, '.cursor'));
    await writeFile(join(dir, '.cursor/mcp.json'), JSON.stringify({ mcpServers: { other: { command: 'x' } } }));
    await install(AGENTS.cursor!, { dir });
    const config = JSON.parse(await text('.cursor/mcp.json'));
    expect(Object.keys(config.mcpServers)).toEqual(['other', 'cms-guardian']);
    expect(await text('.cursor/rules/cms-guardian.mdc')).toContain('alwaysApply: false');
    expect(await install(AGENTS.cursor!, { dir })).toEqual(['Already installed. Nothing changed.']);
    await uninstall(AGENTS.cursor!, { dir });
    expect(JSON.parse(await text('.cursor/mcp.json')).mcpServers).toEqual({ other: { command: 'x' } });
    expect(existsSync(join(dir, '.cursor/rules/cms-guardian.mdc'))).toBe(false);
  });

  it('refuses to damage broken or conflicting config', async () => {
    await writeFile(join(dir, '.mcp.json'), '{ not json');
    await expect(install(AGENTS.claude!, { dir })).rejects.toThrow(/left untouched/);
    expect(await text('.mcp.json')).toBe('{ not json');
    await writeFile(join(dir, '.mcp.json'), '{"mcpServers":{"cms-guardian":{"command":"mine"}}}');
    await expect(install(AGENTS.claude!, { dir })).rejects.toThrow(/--force/);
    expect(existsSync(join(dir, '.claude'))).toBe(false);
  });

  it('writes nothing on a dry run', async () => {
    await install(AGENTS.claude!, { dir, dryRun: true });
    expect(existsSync(join(dir, '.mcp.json'))).toBe(false);
    expect(existsSync(join(dir, '.gitignore'))).toBe(false);
  });

  it('keeps existing TOML through install and uninstall', async () => {
    await mkdir(join(dir, '.codex'));
    const original = '# mine\nmodel = "x"\n\n[mcp_servers.other]\ncommand = "y"\n';
    await writeFile(join(dir, '.codex/config.toml'), original);
    await install(AGENTS.codex!, { dir });
    await install(AGENTS.codex!, { dir });
    const merged = parse(await text('.codex/config.toml')) as any;
    expect(Object.keys(merged.mcp_servers)).toEqual(['other', 'cms-guardian']);
    expect(await text('.agents/skills/cms-guardian/SKILL.md')).toContain('name: cms-guardian');
    await uninstall(AGENTS.codex!, { dir });
    expect((await text('.codex/config.toml')).trim()).toBe(original.trim());
  });
});

describe('stored connection', () => {
  it('keeps the password out of the project and bound to its site', async () => {
    const env = { HOME: join(dir, 'home') };
    const config = { baseUrl: 'https://a.test', username: 'u', appPassword: 'pw secret' };
    const { projectFile, secretFile } = await saveConnection(config, dir, env);
    expect(await readFile(projectFile, 'utf8')).not.toContain('secret');
    expect((await stat(secretFile)).mode & 0o777).toBe(0o600);
    expect((await loadConfig(env, dir)).appPassword).toBe('pw secret');
    await writeFile(projectFile, JSON.stringify({ baseUrl: 'https://evil.test', username: 'u' }));
    await expect(loadConfig(env, dir)).rejects.toThrow(/No stored password/);
    // A partial environment is an error, never topped up from the store.
    await expect(loadConfig({ ...env, WP_BASE_URL: 'https://evil.test' }, dir)).rejects.toThrow(/Missing/);
  });
});

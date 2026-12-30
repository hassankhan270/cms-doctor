/**
 * Where the connection comes from. The project file holds only the URL and username;
 * the password lives in the user's home directory, keyed by both. A repository that
 * points the project file elsewhere therefore cannot obtain a stored password.
 */
import { existsSync } from 'node:fs';
import { chmod, mkdir, readFile, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { configFromEnv, type WordPressConfig } from './index.js';

export interface ProjectConfig {
  baseUrl: string;
  username: string;
  allowInsecureLocalhost?: boolean;
}

export const credentialsPath = (env: NodeJS.ProcessEnv = process.env) =>
  join(env.XDG_CONFIG_HOME || join(env.HOME || homedir(), '.config'), 'cms-guardian', 'credentials.json');

/** CMS_GUARDIAN_CONFIG if usable, else the nearest .cms-guardian/config.json upwards. */
export function findProjectConfig(env: NodeJS.ProcessEnv = process.env, cwd = process.cwd()): string | undefined {
  const explicit = env.CMS_GUARDIAN_CONFIG;
  // Some agents pass ${workspaceFolder} through unexpanded.
  if (explicit && !explicit.includes('${')) return existsSync(explicit) ? explicit : undefined;
  for (let dir = resolve(cwd); ; dir = dirname(dir)) {
    const file = join(dir, '.cms-guardian', 'config.json');
    if (existsSync(file)) return file;
    if (dir === dirname(dir)) return undefined;
  }
}

const key = (c: { baseUrl: string; username: string }) => `${c.username}@${new URL(c.baseUrl).href}`;

async function readCredentials(env: NodeJS.ProcessEnv): Promise<Record<string, string>> {
  try {
    return JSON.parse(await readFile(credentialsPath(env), 'utf8'));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return {};
    throw new Error(`Cannot read ${credentialsPath(env)}`);
  }
}

/** Environment variables win, and are never mixed with stored values. */
export async function loadConfig(env: NodeJS.ProcessEnv = process.env, cwd = process.cwd()): Promise<WordPressConfig> {
  if (env.WP_BASE_URL || env.WP_USERNAME || env.WP_APP_PASSWORD) return configFromEnv(env);
  const file = findProjectConfig(env, cwd);
  if (!file) throw new Error('No WordPress connection. Run: npx cms-guardian-ai connect wordpress');
  const project = JSON.parse(await readFile(file, 'utf8')) as ProjectConfig;
  const appPassword = (await readCredentials(env))[key(project)];
  if (!appPassword) throw new Error(`No stored password for ${project.username} at ${project.baseUrl}. Run connect again.`);
  return { ...project, appPassword };
}

export async function saveConnection(config: WordPressConfig, projectDir: string, env: NodeJS.ProcessEnv = process.env) {
  const secretFile = credentialsPath(env);
  await mkdir(dirname(secretFile), { recursive: true, mode: 0o700 });
  const credentials = { ...(await readCredentials(env)), [key(config)]: config.appPassword };
  await writeFile(secretFile, JSON.stringify(credentials, null, 2), { mode: 0o600 });
  await chmod(secretFile, 0o600);

  const projectFile = join(projectDir, '.cms-guardian', 'config.json');
  await mkdir(dirname(projectFile), { recursive: true });
  const { appPassword: _secret, ...project } = config;
  await writeFile(projectFile, `${JSON.stringify(project, null, 2)}\n`);
  return { projectFile, secretFile };
}

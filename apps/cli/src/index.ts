#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { appendFile, readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { MODULES, toMarkdown, type ModuleName } from '@cms-guardian/core';
import { connect, createServer, pdfPath, reportsDir, runAudit } from '@cms-guardian/mcp-server';
import { findProjectConfig, saveConnection, WordPressAdapter } from '@cms-guardian/wordpress-adapter';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { AGENTS } from './agents.js';
import { install, uninstall, VERSION } from './install.js';
import { ask } from './prompt.js';

const HELP = `CMS Guardian AI ${VERSION}: read-only audits for WordPress

  install --agent <${Object.keys(AGENTS).join('|')}>    Set up an agent in this project
  uninstall --agent <name>                  Remove that setup
  connect wordpress [--url U --username N]  Save a WordPress connection
  doctor                                    Show installation and connection status
  scan [--all | ${MODULES.join(' | ')}]   Run a read-only audit
  config                                    Show which connection is used
  mcp                                       Run the MCP server (used by agents)

Options: --dir <project> --dry-run --force

Optional scan checks:
  --pagespeed [--pagespeed-key K]  Core Web Vitals (sends the home page address to Google)
  --source <folder>                Scan local source code, for example wp-content
  --osv                            Check dependencies (sends names and versions to api.osv.dev)
  --vuln-feed <file>               Match plugins and themes against a downloaded feed`;

async function main(): Promise<void> {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      agent: { type: 'string' },
      dir: { type: 'string', default: process.cwd() },
      url: { type: 'string' },
      username: { type: 'string' },
      all: { type: 'boolean' },
      pagespeed: { type: 'boolean' },
      'pagespeed-key': { type: 'string' },
      source: { type: 'string' },
      osv: { type: 'boolean' },
      'vuln-feed': { type: 'string' },
      'dry-run': { type: 'boolean' },
      force: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  const [command, target] = positionals;
  const dir = resolve(values.dir!);
  if (values.help || !command) return console.log(HELP);
  if (!existsSync(dir)) throw new Error(`No such directory: ${dir}`);

  switch (command) {
    case 'mcp':
      await createServer().connect(new StdioServerTransport());
      return;

    case 'install':
    case 'uninstall': {
      const agent = AGENTS[values.agent ?? ''];
      if (!agent) throw new Error(`Choose --agent ${Object.keys(AGENTS).join(', ')}`);
      const options = { dir, dryRun: values['dry-run'], force: values.force };
      console.log(`CMS Guardian AI ${command}: ${agent.label} in ${dir}\n`);
      if (command === 'uninstall') return console.log((await uninstall(agent, options)).join('\n'));
      if (spawnSync('npx', ['--version'], { shell: process.platform === 'win32' }).status !== 0) {
        throw new Error('npx was not found. Install Node.js 22 or later.');
      }
      console.log((await install(agent, options)).join('\n'));
      if (agent.note) console.log(`\n${agent.note}`);
      const steps = [...agent.next, 'Connect your site: npx cms-guardian-ai connect wordpress', 'Ask: "Run a CMS Guardian AI audit on my WordPress website."'];
      console.log(`\nNext:\n${steps.map((s, i) => `${i + 1}. ${s}`).join('\n')}`);
      return;
    }

    case 'connect': {
      if (target !== 'wordpress') throw new Error('Usage: connect wordpress');
      const questions = [
        ...(values.url ? [] : [{ text: 'WordPress address (https://...): ' }]),
        ...(values.username ? [] : [{ text: 'Username: ' }]),
        { text: 'Application Password (hidden): ', hidden: true },
      ];
      const answers = await ask(questions);
      const baseUrl = values.url ?? answers.shift()!;
      const username = values.username ?? answers.shift()!;
      const appPassword = answers.shift()!;
      if (!baseUrl || !username || !appPassword) throw new Error('Address, username and password are all required');
      const local = ['localhost', '127.0.0.1', '[::1]'].includes(URL.parse(baseUrl)?.hostname ?? '');
      const config = { baseUrl, username, appPassword, ...(local ? { allowInsecureLocalhost: true } : {}) };
      const result = await new WordPressAdapter(config).testConnection(); // Save only what works.
      const { projectFile, secretFile } = await saveConnection(config, dir);
      const ignore = join(dir, '.gitignore');
      const ignored = existsSync(ignore) ? await readFile(ignore, 'utf8') : '';
      const missing = ['.cms-guardian/', 'cms-guardian-reports/'].filter((l) => !ignored.split(/\r?\n/).includes(l));
      if (missing.length) {
        await appendFile(ignore, `${ignored && !ignored.endsWith('\n') ? '\n' : ''}${missing.join('\n')}\n`);
      }
      console.log(`Connected to ${result.site.name} as ${result.user.name} (${result.user.roles.join(', ')}).`);
      console.log(`Site and username: ${projectFile}\nPassword (readable only by you, not encrypted): ${secretFile}`);
      return;
    }

    case 'doctor': {
      process.chdir(dir);
      console.log(`Node ${process.version}`);
      for (const [name, agent] of Object.entries(AGENTS)) {
        const file = join(dir, agent.config);
        const installed = existsSync(file) && (await readFile(file, 'utf8')).includes('cms-guardian');
        console.log(`${name}: ${installed ? `configured in ${agent.config}` : 'not installed'}`);
      }
      const result = await (await connect()).testConnection();
      console.log(`WordPress: connected to ${result.site.url} as ${result.user.name}`);
      console.log(`Companion plugin: ${result.capabilities.companionPlugin ? 'detected' : 'not detected'}`);
      return;
    }

    case 'config':
      process.chdir(dir);
      console.log(process.env.WP_BASE_URL ? 'Using WP_* environment variables' : (findProjectConfig() ?? 'No connection saved'));
      return;

    case 'scan': {
      // Paths are relative to where the command was typed, not to --dir.
      const path = (p?: string) => (p === undefined ? undefined : resolve(p));
      const checks = {
        pagespeed: values.pagespeed,
        pagespeedKey: values['pagespeed-key'],
        source: path(values.source),
        osv: values.osv,
        vulnFeed: path(values['vuln-feed']),
      };
      process.chdir(dir);
      const module = target as ModuleName | undefined;
      if (module && !MODULES.includes(module)) throw new Error(`Unknown scan "${module}"`);
      const report = await runAudit(module && !values.all ? [module] : MODULES, checks);
      console.log(toMarkdown(report));
      console.error(`\nPDF report: ${pdfPath(report)}\nMarkdown and JSON copies are in ${reportsDir()}`);
      return;
    }

    default:
      throw new Error(`Unknown command "${command}"\n\n${HELP}`);
  }
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : error);
  process.exitCode = 1;
});

// Builds the single publishable package: our workspace code in one file, plus the skills.
import { build } from 'esbuild';
import { chmod, cp, rm } from 'node:fs/promises';

await rm('apps/cli/assets', { recursive: true, force: true });
await cp('skills', 'apps/cli/assets/skills', { recursive: true });
await build({
  entryPoints: ['apps/cli/dist/index.js'],
  outfile: 'apps/cli/bundle/cli.js',
  bundle: true,
  platform: 'node',
  format: 'esm',
  external: ['@modelcontextprotocol/sdk', 'node-html-parser', 'pdfkit', 'smol-toml', 'zod'],
});
await chmod('apps/cli/bundle/cli.js', 0o755);

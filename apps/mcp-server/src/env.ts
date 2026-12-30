import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

// The repository's .env. Variables already set take precedence.
const file = fileURLToPath(new URL('../../../.env', import.meta.url));
if (existsSync(file)) process.loadEnvFile(file);

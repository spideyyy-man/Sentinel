#!/usr/bin/env node
import { spawnSync } from 'child_process';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const projectRoot = path.resolve(__dirname, '..', '..');

let args = process.argv.slice(2);
let cliScript = path.join(projectRoot, 'evaluation', 'cli.ts');
if (args[0] === 'review') {
  args = args.slice(1);
  cliScript = path.join(projectRoot, 'evaluation', 'reviewCli.ts');
}

// No shell: folder names and refs must reach the CLI exactly as typed. cwd stays on
// Sentinel itself so nothing in a reviewed folder can be picked up as an executable.
const result = spawnSync(process.execPath, ['--import', 'tsx', cliScript, ...args], {
  cwd: projectRoot,
  stdio: 'inherit',
  env: { ...process.env, SENTINEL_CALLER_CWD: process.cwd() },
});

// A killed or unstartable child must not look like a pass or a gate result.
process.exit(result.status ?? 3);

#!/usr/bin/env node
import { spawnSync } from 'child_process';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const projectRoot = path.resolve(__dirname, '..', '..');

let args = process.argv.slice(2);
if (args[0] === 'connect') process.exit(connect());

/** Anthropic's own tool does the sign-in and keeps the credentials; Sentinel never sees or stores them. */
function connect() {
  console.log('Opening Anthropic\'s sign-in page for the Claude Console. AI reviews are billed there per use; a Claude Pro or Max plan does not cover them.');
  const login = spawnSync('ant', ['auth', 'login'], { cwd: projectRoot, stdio: 'inherit' });
  if (login.status === 0) {
    if (process.env.ANTHROPIC_API_KEY || process.env.ANTHROPIC_AUTH_TOKEN) console.log('Note: ANTHROPIC_API_KEY or ANTHROPIC_AUTH_TOKEN is set and is used instead of this sign-in.');
    console.log('Connected. Use it with: sentinel review <folder> --ai');
    return 0;
  }
  console.error(login.error
    ? 'Anthropic\'s "ant" command-line tool is needed for the sign-in and was not found.\nInstall it: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart\nWindows download: https://github.com/anthropics/anthropic-cli/releases (put ant.exe in a folder on your PATH)\nThen run "sentinel connect" again.'
    : 'The sign-in did not finish. If "ant" on this computer is Apache Ant, put Anthropic\'s "ant" first on your PATH.');
  return 3;
}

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

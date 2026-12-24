import { runReview } from './review';

// Keep stdout for the report; anything the scanner logs goes to stderr.
console.log = console.info = console.error;

async function main(): Promise<void> {
  const outcome = await runReview(process.argv.slice(2), process.env.SENTINEL_CALLER_CWD || process.cwd());
  (outcome.code === 3 ? process.stderr : process.stdout).write(outcome.markdown);
  process.exitCode = outcome.code;
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 3;
});

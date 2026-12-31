/** Folders and names of files that are read by developers or a build machine and never deployed with the app. */
const NOT_SHIPPED = [
  /(?:^|\/)(?:tests?|specs?|__tests__|mocks?|__mocks__|fixtures?|__fixtures__|e2e|testing|cypress|playwright|[\w-]+-tests?|(?:integration|load)_?tests|test-(?:env|data|util|infra|support|\w*server)[\w-]*|\.github|\.devcontainer|\.agents?|\.claude|\.cursor)\//,
  // `docs/` is documentation, `src/app/docs/` a page.
  /^(?:(?!(?:src|app|pages|routes|views)\/)[^/]+\/)*(?:docs?|examples?|cookbooks?)\//,
  /\.(?:test|spec|e2e|test-env|fixture|example|sample)\.[\w.]+$/,
  /(?:^|\/)(?:test_[^/]+|[^/]+_test|tests|conftest)\.py$|(?:^|\/)(?:test_[^/]+|[^/]+_tests?)\.(?:cfg|ini|toml|ya?ml|json)$|(?:^|\/)settings_tests\.py$/,
  /(?:^|\/)(?:[\w.-]*[-_.])?(?:smoke|mocks?|emulators?|demo[-_]seed)\.[cm]?[jt]sx?$|(?:^|\/)\.env\.(?:tests?|e2e|ci)$/,
  /(?:^|\/)(?:playwright|vitest|jest|cypress|karma|wdio)(?:\.[\w-]+)+$/,
  // `scripts/test-login.js` drives the app; `src/routes/test-mail.ts` is part of it.
  /^(?:(?:.*\/)?(?:scripts?|tools?|bin)\/)?(?:test|smoke|ci)-[^/]+\.(?:[cm]?[jt]s|py|sh)$/,
  // Tools beside the app that check or preview it, and the numbered steps of a course.
  /(?:^|\/)scripts?\/(?:[^/]+[-_.])?(?:check|preview|verify|validate|acceptance)(?:[-_.][^/]+)?\.(?:[cm]?[jt]s|py|sh)$|(?:^|\/)(?:validation|(?:step|lesson|chapter|exercise)[-_]?\d+[^/]*)\/|(?:^|\/)_test_[^/]+\.py$/,
  /(?:^|\/)e2e-[^/]+$|[-_.]e2e(?:\.\w+)?$/,
  /(?:^|\/)(?:dev|local|development)\/(?:[^/]+\/)*(?:docker-)?compose[^/]*\.ya?ml$|compose[\w-]*[.-](?:dev|local|development|test|ci)\.ya?ml$/,
  /(?:^|\/)dockerfile\.(?:test|dev|ci)$|(?:^|\/)\.(?:travis|gitlab-ci)\.yml$/,
];

export function isNotShipped(path: string): boolean {
  const lower = path.replace(/\\/g, '/').toLowerCase();
  return NOT_SHIPPED.some((pattern) => pattern.test(lower));
}

const entropy = (s: string) => [...new Set(s)].reduce((sum, c) => {
  const p = s.split(c).length - 1;
  return sum - (p / s.length) * Math.log2(p / s.length);
}, 0);

/** A value a machine made, not one a person typed as a stand-in: the only kind worth reporting outside the app itself. */
export function looksGenerated(value: string): boolean {
  return /^[\w+/=.~-]{16,}$/.test(value) && /\d/.test(value) && /[A-Za-z]/.test(value) && entropy(value) >= 3.5 &&
    !/test|fake|mock|dummy|example|sample|secret|passw|token|e2e|local|build|0123|1234|abcd/i.test(value);
}

import test from 'node:test';
import assert from 'node:assert/strict';
import { runLayer1ConfigAndSecrets } from '../../server/engine/layer1ConfigSecrets';
import { runLayer2AstAnalysis } from '../../server/engine/layer2AstAnalyzer';

const file = (path: string, content: string) => ({ path, content, size: Buffer.byteLength(content) });
const rules = (path: string, content: string): string[] =>
  [
    ...runLayer1ConfigAndSecrets([file(path, content)], 'fullstack').detections,
    ...runLayer2AstAnalysis([file(path, content)], 'fullstack').detections,
  ].map((d) => d.ruleId);

const JS = 'src/routes/app.ts';
const PY = 'app/auth.py';
const GHA = '.github/workflows/ci.yml';

const pairs: [string, string, string, string][] = [
  ['BE-INSECURE-RANDOM', JS,
    'const resetToken = Math.random().toString(36).slice(2);',
    "const resetToken = crypto.randomBytes(32).toString('hex');\nconst jitter = Math.random() * 100;"],
  ['BE-PROTOTYPE-POLLUTION', JS,
    'function merge(t: any, s: any) { for (const k in s) { if (typeof s[k] === "object") merge(t[k], s[k]); else t[k] = s[k]; } }',
    'function merge(t: any, s: any) { for (const k in s) { if (k === "__proto__" || k === "constructor") continue; if (typeof s[k] === "object") merge(t[k], s[k]); else t[k] = s[k]; } }'],
  ['BE-SCRIPT-JSON-INJECTION', JS,
    'const html = `<script>window.S = ${JSON.stringify(state)};</script>`;',
    'const html = `<script>window.S = ${JSON.stringify(state).replace(/</g, "")};</script>`;'],
  ['BE-INSECURE-COOKIE', JS,
    "res.cookie('session', sid);",
    "res.cookie('session', sid, { httpOnly: true, secure: true });\nres.cookie('theme', t);"],
  ['PY-TLS-DISABLED', PY,
    'import requests\nrequests.get(url, verify=False)\n',
    'import requests\nrequests.get(url, timeout=5)\n'],
  ['PY-WEAK-HASH', PY,
    'digest = hashlib.md5(password.encode()).hexdigest()\n',
    'etag = hashlib.md5(body).hexdigest()\n'],
  ['PY-INSECURE-RANDOM', PY,
    'reset_token = "".join(random.choice(ALPHABET) for _ in range(32))\n',
    'reset_token = secrets.token_urlsafe(32)\ndelay = random.random()\n'],
  ['PY-JWT-UNVERIFIED', PY,
    'import jwt\nclaims = jwt.decode(token, options={"verify_signature": False})\n',
    'import jwt\nclaims = jwt.decode(token, key, algorithms=["HS256"])\n'],
  ['CI-GHA-SCRIPT-INJECTION', GHA,
    'on: issues\njobs:\n  a:\n    steps:\n      - run: |\n          echo "${{ github.event.issue.title }}"\n',
    'on: issues\njobs:\n  a:\n    steps:\n      - env:\n          TITLE: ${{ github.event.issue.title }}\n        run: echo "$TITLE"\n'],
  ['CI-GHA-PWN-REQUEST', GHA,
    'on: pull_request_target\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n',
    'on: pull_request\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n'],
];

for (const [rule, path, unsafe, safe] of pairs) {
  test(rule, () => {
    assert.ok(rules(path, unsafe).includes(rule), 'unsafe variant must be reported');
    assert.ok(!rules(path, safe).includes(rule), 'safe variant must not be reported');
  });
}

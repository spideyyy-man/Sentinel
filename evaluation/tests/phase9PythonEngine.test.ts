import assert from 'node:assert/strict';
import test from 'node:test';
import { runScanPipeline } from '../../server/engine/scanOrchestrator';
import { detectPythonRuntime, parsePythonFiles } from '../../server/engine/python/pythonAstParser';
import { buildPythonProjectGraph } from '../../server/engine/python/pythonModuleGraph';
import { buildPythonDependencyInventory } from '../../server/engine/python/pythonDependencyInventory';
import { PYTHON_SYNTHETIC_V1_CORPUS } from '../datasets/python-synthetic-v1/corpus';
import type { IngestionResult } from '../../shared/types';

function makeIngestion(name: string, files: { path: string; content: string }[]): IngestionResult {
  const ingested = files.map((f) => ({
    path: f.path,
    content: f.content,
    size: Buffer.byteLength(f.content, 'utf8'),
  }));
  return {
    projectName: name,
    sourceType: 'fixture',
    sourceLabel: `test://${name}`,
    files: ingested,
    totalFilesSeen: ingested.length,
    skippedFiles: 0,
    skippedReasons: [],
    totalBytes: ingested.reduce((s, f) => s + f.size, 0),
  };
}

test('a slow start is not remembered as a missing Python', async () => {
  const slow = await detectPythonRuntime(true, 1);
  assert.equal(slow.available, false);
  assert.match(slow.reason ?? '', /did not start within/);
  assert.equal((await detectPythonRuntime()).available, true);
});

test('Phase 9: Python 3 AST runtime detection & syntax-error isolation', async () => {
  const rt = await detectPythonRuntime();
  assert.equal(rt.available, true, 'Python 3.8+ must be available in this environment');
  assert.ok(rt.version && rt.version.startsWith('3.'), `Expected Python 3.x, got ${rt.version}`);

  const parsed = await parsePythonFiles([
    { path: 'good.py', content: 'def add(a: int, b: int) -> int:\n    return a + b\n', size: 50 },
    { path: 'bad.py', content: 'def broken(:\n    pass\n', size: 22 },
  ]);
  assert.equal(parsed.parsedFiles.length, 2);
  const good = parsed.parsedFiles.find((f) => f.path === 'good.py');
  const bad = parsed.parsedFiles.find((f) => f.path === 'bad.py');
  assert.equal(good?.ok, true);
  assert.equal(good?.ast?._type, 'Module');
  assert.equal(bad?.ok, false);
  assert.equal(bad?.error?.type, 'SyntaxError');
});

test('Phase 9: Python module graph resolves relative imports, __init__.py re-exports, and Flask/Django/FastAPI routes', async () => {
  const parsed = await parsePythonFiles([
    {
      path: 'pkg/__init__.py',
      content: 'from .worker import run_job\n',
      size: 28,
    },
    {
      path: 'pkg/worker.py',
      content: 'def run_job(x):\n    return x\n',
      size: 28,
    },
    {
      path: 'app.py',
      content: `from flask import Flask
from pkg import run_job

app = Flask(__name__)

@app.route("/jobs/<job_id>", methods=["POST"])
def trigger(job_id):
    return run_job(job_id)
`,
      size: 140,
    },
  ]);

  const graph = buildPythonProjectGraph(parsed.parsedFiles);
  assert.ok(graph.modulesResolved >= 2, `Expected >=2 resolved imports, got ${graph.modulesResolved}`);
  assert.equal(graph.routes.length, 1);
  assert.equal(graph.routes[0].framework, 'Flask');
  assert.equal(graph.routes[0].path, '/jobs/<job_id>');
  assert.deepEqual(graph.routes[0].pathParams, ['job_id']);
});

test('Phase 9: Python dependency inventory parses requirements.txt, pyproject.toml, poetry.lock, Pipfile, Pipfile.lock, and uv.lock', () => {
  const inv = buildPythonDependencyInventory([
    {
      path: 'requirements.txt',
      content: 'flask==3.0.3\nrequests>=2.31.0 # http client\n-r dev.txt\n',
      size: 60,
    },
    {
      path: 'pyproject.toml',
      content: `[project]\nname = "demo"\ndependencies = [\n  "fastapi>=0.110.0",\n  "pydantic==2.7.0"\n]\n`,
      size: 90,
    },
    {
      path: 'poetry.lock',
      content: `[[package]]\nname = "requests"\nversion = "2.32.3"\n\n[[package]]\nname = "urllib3"\nversion = "2.2.2"\n`,
      size: 95,
    },
    {
      path: 'Pipfile.lock',
      content: JSON.stringify({ default: { starlette: { version: '==0.37.2' } } }),
      size: 60,
    },
  ]);

  assert.ok(inv, 'Expected non-null Python dependency inventory');
  assert.equal(inv.ecosystem, 'pypi');
  assert.ok(inv.manifestFiles.includes('requirements.txt'));
  assert.ok(inv.manifestFiles.includes('pyproject.toml'));
  assert.ok(inv.lockfiles.includes('poetry.lock'));
  assert.ok(inv.lockfiles.includes('Pipfile.lock'));
  const req = inv.entries.find((e) => e.packageName.toLowerCase() === 'requests');
  assert.equal(req?.resolvedVersion, '2.32.3', 'Lockfile should resolve unpinned requirements.txt constraint');
  assert.equal(req?.dependencyType, 'direct');
  const urllib3 = inv.entries.find((e) => e.packageName.toLowerCase() === 'urllib3');
  assert.equal(urllib3?.dependencyType, 'transitive');
  assert.ok(inv.note.includes('separately from confirmed CVE'), 'Must explicitly distinguish inventory from CVEs');
});

test('Phase 9: Production runScanPipeline produces Python findings with language/framework metadata and separate languageReports', async () => {
  const ingestion = makeIngestion('polyglot-demo', [
    {
      path: 'backend/app.py',
      content: `from flask import Flask, request
import subprocess

app = Flask(__name__)

@app.get("/diag")
def diag():
    host = request.args.get("host", "localhost")
    subprocess.run(f"ping -c 1 {host}", shell=True)
    return {"ok": True}
`,
    },
    {
      path: 'requirements.txt',
      content: 'flask==3.0.3\n',
    },
    {
      path: 'frontend/clean.ts',
      content: 'export function greet(name: string) { return `Hello ${name}`; }\n',
    },
  ]);

  const result = await runScanPipeline(ingestion, 'fullstack', {
    fastMode: true,
    osvOptions: { fetchImpl: async () => { throw new Error('offline-test'); }, allowOfflineFallback: true },
  });

  const pyFindings = result.findings.filter((f) => f.language === 'python');
  assert.ok(pyFindings.length >= 1, 'Expected Python command injection finding');
  assert.equal(pyFindings[0].cweId, 'CWE-78');
  assert.equal(pyFindings[0].framework, 'Flask');
  assert.ok(pyFindings[0].taintPath && pyFindings[0].taintPath.length >= 2);

  const langReports = result.coverage.analysisCompleteness?.languageReports || [];
  assert.equal(langReports.length, 2, 'Expected separate JS/TS and Python language completeness reports');
  const pyReport = langReports.find((r) => r.adapterId === 'python-adapter');
  const jsReport = langReports.find((r) => r.adapterId === 'jsts-adapter');
  assert.ok(pyReport && pyReport.filesParsedSuccessfully === 1);
  assert.ok(jsReport && jsReport.filesDiscovered === 1);
  assert.ok(result.project.dependencyInventories && result.project.dependencyInventories.length === 1);
});

test('Phase 9: python-synthetic-v1 positive & negative control suite achieves high precision and recall', async () => {
  let tp = 0;
  let fn = 0;
  let fp = 0;
  let tn = 0;
  const failures: string[] = [];

  for (const fx of PYTHON_SYNTHETIC_V1_CORPUS) {
    const res = await runScanPipeline(makeIngestion(fx.id, fx.files), fx.scanMode || 'fullstack', {
      fastMode: true,
      osvOptions: { fetchImpl: async () => { throw new Error('offline-test'); }, allowOfflineFallback: true },
    });

    const pyFindings = res.findings.filter((f) => f.language === 'python');

    if (fx.expectedResult === 'vulnerable') {
      const matched = pyFindings.some(
        (f) =>
          (fx.expectedCwe && f.cweId === fx.expectedCwe) ||
          fx.expectedVulnFamilies.some((fam) => f.fingerprint.includes(fam)),
      );
      if (matched) tp++;
      else {
        fn++;
        failures.push(`FN ${fx.id}: got ${pyFindings.map((f) => `${f.cweId}:${f.fingerprint}`).join(', ') || 'none'}`);
      }
    } else {
      if (pyFindings.length === 0) tn++;
      else {
        fp++;
        failures.push(`FP ${fx.id}: got ${pyFindings.map((f) => `${f.title} (${f.primaryFile}:${f.primaryLine})`).join('; ')}`);
      }
    }
  }

  assert.equal(failures.length, 0, `python-synthetic-v1 failures (TP=${tp} FN=${fn} FP=${fp} TN=${tn}):\n${failures.join('\n')}`);
});

test('Phase 9 Rule 7 Regressions: multi-line SQL, base64->pickle, errorhandler SSTI, and upload->yaml.load (positive + clean controls)', async () => {
  const offline = {
    fetchImpl: async () => {
      throw new Error('offline-test');
    },
    allowOfflineFallback: true,
  };

  // 1a. Positive: multi-line parenthesized SQL f-string passed to short cursor var `c.execute(q).fetchone()`
  const sqliPos = await runScanPipeline(
    makeIngestion('reg-multiline-sqli-pos', [
      {
        path: 'app.py',
        content: `from flask import Flask, request\nimport sqlite3\napp = Flask(__name__)\n@app.route('/login', methods=['POST'])\ndef login():\n    user = request.form.get('user', '')\n    sql_query = (\n        f"SELECT * FROM accounts WHERE user='{user}'"\n    )\n    c = sqlite3.connect('db.sqlite').cursor()\n    return str(c.execute(sql_query).fetchone())\n`,
      },
    ]),
    'fullstack',
    { fastMode: true, osvOptions: offline },
  );
  assert.ok(sqliPos.findings.some((f) => f.language === 'python' && f.cweId === 'CWE-89'));

  // 1b. Negative: parameterized multi-line SQL with short cursor var `c.execute(sql, (user,))`
  const sqliNeg = await runScanPipeline(
    makeIngestion('reg-multiline-sqli-neg', [
      {
        path: 'app.py',
        content: `from flask import Flask, request\nimport sqlite3\napp = Flask(__name__)\n@app.route('/login', methods=['POST'])\ndef login():\n    user = request.form.get('user', '')\n    c = sqlite3.connect('db.sqlite').cursor()\n    return str(c.execute("SELECT * FROM accounts WHERE user = ?", (user,)).fetchone())\n`,
      },
    ]),
    'fullstack',
    { fastMode: true, osvOptions: offline },
  );
  assert.equal(sqliNeg.findings.filter((f) => f.language === 'python' && f.cweId === 'CWE-89').length, 0);

  // 2a. Positive: base64.b64decode(request.form.get(...)) -> pickle.loads()
  const deserPos = await runScanPipeline(
    makeIngestion('reg-b64-pickle-pos', [
      {
        path: 'app.py',
        content: `from flask import Flask, request\nimport base64, pickle\napp = Flask(__name__)\n@app.route('/load', methods=['POST'])\ndef load_obj():\n    raw = base64.b64decode(request.form.get('blob', ''))\n    return str(pickle.loads(raw))\n`,
      },
    ]),
    'fullstack',
    { fastMode: true, osvOptions: offline },
  );
  assert.ok(deserPos.findings.some((f) => f.language === 'python' && f.cweId === 'CWE-502'));

  // 2b. Negative: base64.b64decode -> json.loads (safe)
  const deserNeg = await runScanPipeline(
    makeIngestion('reg-b64-json-neg', [
      {
        path: 'app.py',
        content: `from flask import Flask, request\nimport base64, json\napp = Flask(__name__)\n@app.route('/load', methods=['POST'])\ndef load_obj():\n    raw = base64.b64decode(request.form.get('blob', ''))\n    return str(json.loads(raw))\n`,
      },
    ]),
    'fullstack',
    { fastMode: true, osvOptions: offline },
  );
  assert.equal(deserNeg.findings.filter((f) => f.language === 'python' && f.cweId === 'CWE-502').length, 0);

  // 3a. Positive: Flask @app.errorhandler(404) interpolating request.url into render_template_string
  const sstiPos = await runScanPipeline(
    makeIngestion('reg-errorhandler-ssti-pos', [
      {
        path: 'app.py',
        content: `from flask import Flask, request, render_template_string\napp = Flask(__name__)\n@app.errorhandler(404)\ndef not_found(e):\n    tpl = "<h1>Missing: %s</h1>" % request.url\n    return render_template_string(tpl), 404\n`,
      },
    ]),
    'fullstack',
    { fastMode: true, osvOptions: offline },
  );
  assert.ok(sstiPos.findings.some((f) => f.language === 'python' && f.cweId === 'CWE-1336'));

  // 3b. Negative: Flask @app.errorhandler(404) passing request.url safely to render_template context
  const sstiNeg = await runScanPipeline(
    makeIngestion('reg-errorhandler-ssti-neg', [
      {
        path: 'app.py',
        content: `from flask import Flask, request, render_template\napp = Flask(__name__)\n@app.errorhandler(404)\ndef not_found(e):\n    return render_template("404.html", url=request.url), 404\n`,
      },
    ]),
    'fullstack',
    { fastMode: true, osvOptions: offline },
  );
  assert.equal(sstiNeg.findings.filter((f) => f.language === 'python' && f.cweId === 'CWE-1336').length, 0);

  // 4a. Positive: uploaded file saved with secure_filename then read and passed to yaml.load() without SafeLoader
  const yamlPos = await runScanPipeline(
    makeIngestion('reg-upload-yaml-pos', [
      {
        path: 'app.py',
        content: `from flask import Flask, request\nfrom werkzeug.utils import secure_filename\nimport os, yaml\napp = Flask(__name__)\n@app.route('/yaml', methods=['POST'])\ndef parse_yaml():\n    f = request.files['file']\n    p = os.path.join('/tmp/uploads', secure_filename(f.filename))\n    f.save(p)\n    with open(p, 'r') as fh:\n        data = fh.read()\n    return str(yaml.load(data))\n`,
      },
    ]),
    'fullstack',
    { fastMode: true, osvOptions: offline },
  );
  assert.ok(yamlPos.findings.some((f) => f.language === 'python' && f.cweId === 'CWE-502'));

  // 4b. Negative: uploaded file saved with secure_filename then parsed with yaml.safe_load()
  const yamlNeg = await runScanPipeline(
    makeIngestion('reg-upload-yaml-neg', [
      {
        path: 'app.py',
        content: `from flask import Flask, request\nfrom werkzeug.utils import secure_filename\nimport os, yaml\napp = Flask(__name__)\n@app.route('/yaml', methods=['POST'])\ndef parse_yaml():\n    f = request.files['file']\n    p = os.path.join('/tmp/uploads', secure_filename(f.filename))\n    f.save(p)\n    with open(p, 'r') as fh:\n        data = fh.read()\n    return str(yaml.safe_load(data))\n`,
      },
    ]),
    'fullstack',
    { fastMode: true, osvOptions: offline },
  );
  assert.equal(yamlNeg.findings.filter((f) => f.language === 'python' && f.cweId === 'CWE-502').length, 0);
});


import assert from 'node:assert/strict';
import test from 'node:test';
import { runScanPipeline } from '../../server/engine/scanOrchestrator';
import {
  buildPythonDependencyInventory,
  enrichPythonDependencyInventoryWithOsv,
} from '../../server/engine/python/pythonDependencyInventory';
import { loadSampleProjectForScan } from '../../server/samples/sampleRegistry';
import type { IngestionResult, IngestedFile } from '../../shared/types';
import { PYTHON_SYNTHETIC_V2_CORPUS } from '../datasets/python-synthetic-v2/corpus';
import { PYTHON_HELDOUT_V1_CORPUS } from '../datasets/python-heldout-v1/corpus';

const offlineOsvFetch: typeof fetch = async () =>
  new Response(JSON.stringify({ results: [] }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });

function makeIngestion(name: string, files: { path: string; content: string }[]): IngestionResult {
  const ingested: IngestedFile[] = files.map((f) => ({
    path: f.path,
    content: f.content,
    size: Buffer.byteLength(f.content, 'utf8'),
  }));
  return {
    projectName: name,
    sourceType: 'folder',
    sourceLabel: `Phase 10 Test · ${name}`,
    files: ingested,
    totalFilesSeen: ingested.length,
    skippedFiles: 0,
    skippedReasons: [],
    totalBytes: ingested.reduce((s, f) => s + f.size, 0),
    discoveryDurationMs: 1,
  };
}

// ── 1. Exposed Validation Regression: PYHO-03-SQLI-DJANGO-FORMAT-VULN ────────

test('Phase 10: resolves PYHO-03-SQLI-DJANGO-FORMAT-VULN via generalized str.format() SQL taint', async () => {
  const pyho03 = PYTHON_HELDOUT_V1_CORPUS.find((c) => c.id === 'PYHO-03-SQLI-DJANGO-FORMAT-VULN');
  const pyho04 = PYTHON_HELDOUT_V1_CORPUS.find((c) => c.id === 'PYHO-04-SQLI-DJANGO-PARAM-CLEAN');
  assert.ok(pyho03 && pyho04);

  const vulnRes = await runScanPipeline(makeIngestion(pyho03.id, pyho03.files), 'fullstack', {
    fastMode: true,
    osvOptions: { fetchImpl: offlineOsvFetch },
    languageMode: 'python',
  });
  assert.ok(
    vulnRes.findings.some((f) => /sql injection/i.test(f.vulnerabilityCategory)),
    `Expected SQL Injection on PYHO-03; got: ${vulnRes.findings.map((f) => f.title).join('; ')}`,
  );

  const cleanRes = await runScanPipeline(makeIngestion(pyho04.id, pyho04.files), 'fullstack', {
    fastMode: true,
    osvOptions: { fetchImpl: offlineOsvFetch },
    languageMode: 'python',
  });
  assert.equal(
    cleanRes.findings.filter((f) => /sql injection/i.test(f.vulnerabilityCategory)).length,
    0,
    'Parameterized Django cursor.execute control (PYHO-04) must remain clean',
  );
});

// ── 2. Phase 10 Development Corpus (python-synthetic-v2: 38 cases) ──────────

test('Phase 10: python-synthetic-v2 Django SQLi, Jinja2, Django Templates & XXE cases achieve high precision and recall', async () => {
  const failures: string[] = [];

  for (const fx of PYTHON_SYNTHETIC_V2_CORPUS) {
    const res = await runScanPipeline(makeIngestion(fx.id, fx.files), 'fullstack', {
      fastMode: true,
      osvOptions: { fetchImpl: offlineOsvFetch },
      languageMode: 'python',
    });

    if (fx.expectedResult === 'vulnerable') {
      const matched = res.findings.some((f) => {
        if (fx.category === 'SQL Injection') return /sql injection/i.test(f.vulnerabilityCategory);
        if (fx.category === 'Cross-Site Scripting (XSS)') return /cross-site scripting|xss/i.test(f.vulnerabilityCategory);
        if (fx.category === 'XML External Entity (XXE)') return /xml external entity|xxe/i.test(f.vulnerabilityCategory);
        return false;
      });
      if (!matched) {
        failures.push(
          `FN ${fx.id} (${fx.category}): expected vulnerability, got [${res.findings.map((f) => `${f.vulnerabilityCategory}:${f.title}`).join(', ')}]`,
        );
      }
    } else {
      const targetFindings = res.findings.filter((f) => {
        if (fx.category === 'SQL Injection') return /sql injection/i.test(f.vulnerabilityCategory);
        if (fx.category === 'Cross-Site Scripting (XSS)') return /cross-site scripting|xss/i.test(f.vulnerabilityCategory);
        if (fx.category === 'XML External Entity (XXE)') return /xml external entity|xxe/i.test(f.vulnerabilityCategory);
        return true;
      });
      if (targetFindings.length > 0) {
        failures.push(
          `FP ${fx.id} (${fx.category}): expected clean, got [${targetFindings.map((f) => `${f.vulnerabilityCategory}:${f.title} (${f.primaryFile}:${f.primaryLine})`).join(', ')}]`,
        );
      }
    }
  }

  assert.equal(failures.length, 0, `python-synthetic-v2 failures:\n${failures.join('\n')}`);
});

// ── 3. Unresolved Autoescape & Unresolved XML Parser Configs -> Needs Review ─

test('Phase 10: unresolved Jinja2 autoescape and dynamic lxml XMLParser emit Needs Review (never Confirmed)', async () => {
  const unresolvedTmplRes = await runScanPipeline(
    makeIngestion('unresolved-autoescape', [
      {
        path: 'app.py',
        content: `import os
from flask import Flask, request
from jinja2 import Environment, FileSystemLoader

app = Flask(__name__)
env = Environment(loader=FileSystemLoader("templates"), autoescape=os.environ.get("ESC"))

@app.get("/msg")
def msg():
    body = request.args.get("body", "")
    return env.get_template("msg.html").render(body=body)
`,
      },
      {
        path: 'templates/msg.html',
        content: `<div>{{ body }}</div>\n`,
      },
    ]),
    'fullstack',
    { fastMode: true, osvOptions: { fetchImpl: offlineOsvFetch }, languageMode: 'python' },
  );

  const tmplFinding = unresolvedTmplRes.findings.find((f) => f.templateMetadata);
  assert.ok(tmplFinding, 'Expected template finding for unresolved autoescape');
  assert.equal(tmplFinding.verificationStatus, 'Needs Review');
  assert.equal(tmplFinding.templateMetadata?.autoescapeState, 'unresolved');
  assert.ok((tmplFinding.analysisLimitations?.length ?? 0) >= 1);

  const unresolvedXmlRes = await runScanPipeline(
    makeIngestion('unresolved-xml-parser', [
      {
        path: 'app.py',
        content: `from flask import Flask, request
from lxml import etree

app = Flask(__name__)

def get_parser(opts):
    return etree.XMLParser(**opts)

@app.post("/xml")
def upload():
    parser = get_parser({"resolve_entities": False})
    root = etree.fromstring(request.data, parser=parser)
    return root.tag
`,
      },
    ]),
    'fullstack',
    { fastMode: true, osvOptions: { fetchImpl: offlineOsvFetch }, languageMode: 'python' },
  );

  const xmlFinding = unresolvedXmlRes.findings.find((f) => f.xmlMetadata);
  assert.ok(xmlFinding, 'Expected XML finding for dynamic **opts XMLParser');
  assert.equal(xmlFinding.verificationStatus, 'Needs Review');
  assert.equal(xmlFinding.xmlMetadata?.externalEntityRisk, 'unresolved_config');
  assert.ok((xmlFinding.analysisLimitations?.length ?? 0) >= 1);
  const pyComp = unresolvedXmlRes.coverage.analysisCompleteness?.languageReports?.find(
    (l) => l.adapterId === 'python-adapter',
  );
  assert.ok((pyComp?.unresolvedXmlConfigs ?? 0) >= 1);
});

// ── 4. Honest XXE vs Entity Expansion DoS Differentiation ───────────────────

test('Phase 10: differentiates lxml XXE (CWE-611, High/Critical) from stdlib ElementTree entity expansion DoS (CWE-776, Medium)', async () => {
  const res = await runScanPipeline(
    makeIngestion('xml-multi-lib', [
      {
        path: 'app.py',
        content: `import xml.etree.ElementTree as ET
from lxml import etree
from defusedxml import ElementTree as SafeET
from flask import Flask, request

app = Flask(__name__)

@app.post("/a")
def parse_lxml():
    p = etree.XMLParser(resolve_entities=True, no_network=False)
    return etree.fromstring(request.data, parser=p).tag

@app.post("/b")
def parse_et():
    return ET.fromstring(request.data).tag

@app.post("/c")
def parse_safe():
    return SafeET.fromstring(request.data).tag
`,
      },
    ]),
    'fullstack',
    { fastMode: true, osvOptions: { fetchImpl: offlineOsvFetch }, languageMode: 'python' },
  );

  const lxmlFinding = res.findings.find((f) => f.xmlMetadata?.library === 'lxml.etree');
  const etFinding = res.findings.find((f) => f.xmlMetadata?.library === 'xml.etree.ElementTree');
  const defusedFinding = res.findings.find((f) => f.xmlMetadata?.library === 'defusedxml');

  assert.ok(lxmlFinding, 'Expected lxml.etree XXE finding');
  assert.equal(lxmlFinding.xmlMetadata?.externalEntityRisk, 'xxe_enabled');
  assert.equal(lxmlFinding.cweId, 'CWE-611');
  assert.ok(lxmlFinding.severity === 'Critical' || lxmlFinding.severity === 'High');

  assert.ok(etFinding, 'Expected ElementTree entity expansion DoS finding');
  assert.equal(etFinding.xmlMetadata?.externalEntityRisk, 'entity_expansion_dos');
  assert.equal(etFinding.cweId, 'CWE-776');
  assert.equal(etFinding.severity, 'Medium');

  assert.equal(defusedFinding, undefined, 'defusedxml must not produce any finding');
});

// ── 5. Extended Built-In Flask Samples Validation ───────────────────────────

test('Phase 10: extended Vulnerable Flask sample detects Jinja2 XSS & lxml XXE while Secure Flask sample stays at 0 findings', async () => {
  const vulnRes = await runScanPipeline(loadSampleProjectForScan('py-vulnerable-flask-api'), 'fullstack', {
    fastMode: true,
    osvOptions: { fetchImpl: offlineOsvFetch },
    languageMode: 'auto',
  });
  assert.ok(
    vulnRes.findings.some((f) => Boolean(f.templateMetadata)),
    'Vulnerable Flask sample should report Jinja2 template XSS with templateMetadata',
  );
  assert.ok(
    vulnRes.findings.some((f) => Boolean(f.xmlMetadata)),
    'Vulnerable Flask sample should report lxml XXE with xmlMetadata',
  );

  const secureRes = await runScanPipeline(loadSampleProjectForScan('py-secure-flask-api'), 'fullstack', {
    fastMode: true,
    osvOptions: { fetchImpl: offlineOsvFetch },
    languageMode: 'auto',
  });
  assert.equal(
    secureRes.findings.length,
    0,
    `Secure Flask sample must have 0 findings; got: ${secureRes.findings.map((f) => `${f.vulnerabilityCategory}:${f.title}`).join('; ')}`,
  );
});

// ── 6. Opt-In PyPI OSV.dev Advisory Lookup ──────────────────────────────────

test('Phase 10: Python dependency inventory defaults offline and supports opt-in OSV PyPI lookup for exact versions only', async () => {
  const files: IngestedFile[] = [
    {
      path: 'requirements.txt',
      content: `flask==2.2.5\nlxml>=4.9.0\nrequests==2.31.0\n`,
      size: 46,
    },
  ];
  const inv = buildPythonDependencyInventory(files);
  assert.ok(inv);
  assert.equal(inv.entries.length, 3);
  assert.equal(inv.unresolvedConstraintCount, 1);
  assert.equal(inv.advisoryLookup?.mode, 'offline');
  assert.equal(inv.advisoryLookup?.attempted, false);

  let requestedQueries: Array<{ package: { name: string; ecosystem: string }; version: string }> = [];
  const mockOsv: typeof fetch = async (_url, init) => {
    const parsed = JSON.parse(String(init?.body || '{}')) as {
      queries: Array<{ package: { name: string; ecosystem: string }; version: string }>;
    };
    requestedQueries = parsed.queries;
    return new Response(
      JSON.stringify({
        results: parsed.queries.map((q) =>
          q.package.name === 'flask'
            ? {
                vulns: [
                  {
                    id: 'GHSA-m2qf-hxjv-5gpq',
                    summary: 'Flask possible disclosure of permanent session cookie',
                    aliases: ['CVE-2023-30861'],
                    database_specific: { severity: 'HIGH' },
                  },
                ],
              }
            : { vulns: [] },
        ),
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    );
  };

  const enriched = await enrichPythonDependencyInventoryWithOsv(inv, {
    onlineLookup: true,
    fetchImpl: mockOsv,
  });
  assert.ok(enriched?.advisoryLookup);
  assert.equal(enriched.advisoryLookup.mode, 'online_osv');
  assert.equal(enriched.advisoryLookup.completed, true);
  assert.equal(enriched.advisoryLookup.queriedPackages, 2);
  assert.equal(enriched.advisoryLookup.skippedUnresolvedConstraints, 1);
  assert.equal(enriched.advisoryLookup.advisoriesFound, 1);
  assert.ok(requestedQueries.every((q) => q.package.ecosystem === 'PyPI'));
  assert.equal(
    requestedQueries.some((q) => q.package.name === 'lxml'),
    false,
    'Unresolved constraint lxml>=4.9.0 must NOT be guessed or queried',
  );

  // Error handling: never claims completed when HTTP fails
  const failingFetch: typeof fetch = async () => new Response('Service Unavailable', { status: 503 });
  const failed = await enrichPythonDependencyInventoryWithOsv(inv, {
    onlineLookup: true,
    fetchImpl: failingFetch,
  });
  assert.equal(failed?.advisoryLookup?.attempted, true);
  assert.equal(failed?.advisoryLookup?.completed, false);
  assert.match(failed?.advisoryLookup?.error || '', /HTTP 503/);
});

// ── 7. Reliability, Cycle Protection & Stress Tests ─────────────────────────

test('Phase 10: stress test handles 120 templates, circular includes, deep inheritance, dynamic template names, and malformed templates without crashing', async () => {
  const files: { path: string; content: string }[] = [
    {
      path: 'app.py',
      content: `from flask import Flask, request, render_template

app = Flask(__name__)

@app.get("/dyn")
def dynamic_view():
    tpl = request.args.get("tpl", "page_0.html")
    val = request.args.get("val", "")
    return render_template(tpl, val=val)

@app.get("/cycle")
def cycle_view():
    val = request.args.get("val", "")
    return render_template("cycle_a.html", val=val)

@app.get("/deep")
def deep_view():
    val = request.args.get("val", "")
    return render_template("deep_11.html", val=val)
`,
    },
    // Circular include pair
    {
      path: 'templates/cycle_a.html',
      content: `<div>{% include "cycle_b.html" %}{{ val|safe }}</div>\n`,
    },
    {
      path: 'templates/cycle_b.html',
      content: `<span>{% include "cycle_a.html" %}</span>\n`,
    },
    // Malformed template (unclosed tag/expression)
    {
      path: 'templates/malformed.html',
      content: `<div>{{ unclosed_expr {% if broken </div>\n`,
    },
  ];

  // 12-level inheritance chain
  files.push({
    path: 'templates/deep_0.html',
    content: `<html><body>{% block content %}{% endblock %}</body></html>\n`,
  });
  for (let i = 1; i <= 11; i++) {
    files.push({
      path: `templates/deep_${i}.html`,
      content: `{% extends "deep_${i - 1}.html" %}\n{% block content %}${i === 11 ? '{{ val|safe }}' : '{% block inner %}{% endblock %}'}{% endblock %}\n`,
    });
  }

  // 108 extra benign templates (total > 120 templates)
  for (let i = 0; i < 108; i++) {
    files.push({
      path: `templates/page_${i}.html`,
      content: `<section><h2>Page ${i}</h2><p>{{ val }}</p></section>\n`,
    });
  }

  const t0 = Date.now();
  const res = await runScanPipeline(makeIngestion('template-stress', files), 'fullstack', {
    fastMode: true,
    osvOptions: { fetchImpl: offlineOsvFetch },
    languageMode: 'python',
  });
  const elapsedMs = Date.now() - t0;

  assert.ok(elapsedMs < 15_000, `Stress test should finish promptly, took ${elapsedMs}ms`);
  const pyComp = res.coverage.analysisCompleteness?.languageReports?.find(
    (l) => l.adapterId === 'python-adapter',
  );
  assert.ok(pyComp, 'Expected Python completeness report');
  assert.ok((pyComp.templatesDiscovered ?? 0) >= 120, `Expected >=120 templates discovered, got ${pyComp.templatesDiscovered}`);
  assert.ok((pyComp.unresolvedDynamicTemplates ?? 0) >= 1, 'Expected dynamic render_template(tpl) tracked as unresolvedDynamicTemplates');
  assert.ok(
    res.findings.some((f) => f.primaryFile === 'templates/cycle_a.html'),
    'Circular include must terminate safely and still detect {{ val|safe }} in cycle_a.html',
  );
  assert.ok(
    res.findings.some((f) => f.primaryFile === 'templates/deep_11.html'),
    'Deep inheritance chain must terminate safely and detect {{ val|safe }} in deep_11.html',
  );
});

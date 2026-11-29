import type { BenchmarkGroundTruthCase } from '../../types';

/**
 * Evidence-backed ground truth definitions for pinned official Python vulnerable
 * benchmark repositories (`python-official-benchmarks-v1`).
 *
 * Repositories verified from actual pinned snapshots (never executed, deps never installed):
 *   1. adeyosemanputra/pygoat @ 2aa4cc14f251 (OWASP PyGoat — Django + Flask dockerized labs, MIT)
 *   2. we45/Vulnerable-Flask-App @ b6a4f97afd46 (Vulnerable Flask App — Flask + SQLAlchemy + PyYAML)
 *
 * Strictly separates statically detectable supported classes from unsupported /
 * template-only / XXE / semantic business-logic classes.
 */
export const PYTHON_BENCHMARK_GROUND_TRUTH: BenchmarkGroundTruthCase[] = [
  // =========================================================================
  // 1. OWASP PyGoat (adeyosemanputra/pygoat @ 2aa4cc14f251)
  // =========================================================================
  {
    id: 'PYGOAT-CMDI-01',
    repository: 'adeyosemanputra/pygoat',
    title: 'Command Injection via Branch-Constructed Shell Command in subprocess.Popen(shell=True)',
    category: 'Command Injection',
    kind: 'static_detectable',
    supportStatus: 'supported',
    file: 'dockerized_labs/command_injection_lab/app.py',
    lineRange: [18, 34],
    expectedCwe: 'CWE-78',
    expectedVulnFamilies: ['command-injection'],
    expectedRuleIds: ['PY-CMD-INJECTION'],
    evidenceSource:
      'Verified in adeyosemanputra/pygoat@2aa4cc14f251 dockerized_labs/command_injection_lab/app.py:19-31 (domain = request.form.get("domain") -> if/else f-string -> subprocess.Popen(command, shell=True))',
    notes: 'Branch-dependent shell command construction reaching subprocess.Popen(..., shell=True).',
  },
  {
    id: 'PYGOAT-EVAL-01',
    repository: 'adeyosemanputra/pygoat',
    title: 'Dynamic Code Execution via eval(request.form.get("val"))',
    category: 'Code Execution',
    kind: 'static_detectable',
    supportStatus: 'supported',
    file: 'dockerized_labs/command_injection_lab/app.py',
    lineRange: [45, 52],
    expectedCwe: 'CWE-94',
    expectedVulnFamilies: ['code-execution'],
    expectedRuleIds: ['PY-CODE-EXEC'],
    evidenceSource:
      'Verified in adeyosemanputra/pygoat@2aa4cc14f251 dockerized_labs/command_injection_lab/app.py:48-49 (expression = request.form.get("val", "") -> eval(expression))',
    notes: 'Direct untrusted Flask form input passed to Python built-in eval().',
  },
  {
    id: 'PYGOAT-SQLI-01',
    repository: 'adeyosemanputra/pygoat',
    title: 'SQL Injection via f-string Interpolated sqlite3 cursor.execute()',
    category: 'SQL Injection',
    kind: 'static_detectable',
    supportStatus: 'supported',
    file: 'dockerized_labs/sql_injection_lab/app.py',
    lineRange: [45, 60],
    expectedCwe: 'CWE-89',
    expectedVulnFamilies: ['sql-injection'],
    expectedRuleIds: ['PY-SQL-INJECTION'],
    evidenceSource:
      'Verified in adeyosemanputra/pygoat@2aa4cc14f251 dockerized_labs/sql_injection_lab/app.py:46-57 (username/password from request.form -> f"SELECT ... WHERE username=\'{username}\'" -> c.execute(sql_query))',
    notes: 'Classic SQL injection in PyGoat SQL injection lab login handler.',
  },
  {
    id: 'PYGOAT-PATH-01',
    repository: 'adeyosemanputra/pygoat',
    title: 'Path Traversal via os.path.join() + open() on Untrusted Form Parameter',
    category: 'Path Traversal',
    kind: 'static_detectable',
    supportStatus: 'supported',
    file: 'dockerized_labs/ssrf_lab/app.py',
    lineRange: [17, 25],
    expectedCwe: 'CWE-22',
    expectedVulnFamilies: ['path-traversal'],
    expectedRuleIds: ['PY-PATH-TRAVERSAL'],
    evidenceSource:
      'Verified in adeyosemanputra/pygoat@2aa4cc14f251 dockerized_labs/ssrf_lab/app.py:18-22 (file = request.form.get("blog") -> os.path.join(..., file) -> open(file_path, "r"))',
    notes: 'Lab 1 intentionally reads arbitrary files without canonical confinement check.',
  },
  {
    id: 'PYGOAT-SSRF-01',
    repository: 'adeyosemanputra/pygoat',
    title: 'SSRF via Unvalidated requests.get(request.form.get("url"))',
    category: 'SSRF',
    kind: 'static_detectable',
    supportStatus: 'supported',
    file: 'dockerized_labs/ssrf_lab/app.py',
    lineRange: [34, 40],
    expectedCwe: 'CWE-918',
    expectedVulnFamilies: ['ssrf'],
    expectedRuleIds: ['PY-SSRF'],
    evidenceSource:
      'Verified in adeyosemanputra/pygoat@2aa4cc14f251 dockerized_labs/ssrf_lab/app.py:35-37 (url = request.form.get("url") -> requests.get(url))',
    notes: 'Lab 2 fetches user-supplied URL without host allowlist or private IP validation.',
  },
  {
    id: 'PYGOAT-DESER-01',
    repository: 'adeyosemanputra/pygoat',
    title: 'Unsafe Deserialization via pickle.loads() on Base64-Decoded Form Input',
    category: 'Unsafe Deserialization',
    kind: 'static_detectable',
    supportStatus: 'supported',
    file: 'dockerized_labs/insec_des_lab/main.py',
    lineRange: [36, 42],
    expectedCwe: 'CWE-502',
    expectedVulnFamilies: ['unsafe-deserialization'],
    expectedRuleIds: ['PY-UNSAFE-DESER'],
    evidenceSource:
      'Verified in adeyosemanputra/pygoat@2aa4cc14f251 dockerized_labs/insec_des_lab/main.py:37-40 (serialized_data = request.form.get(...) -> base64.b64decode -> pickle.loads)',
    notes: 'Arbitrary pickle deserialization of attacker-supplied payload.',
  },
  {
    id: 'PYGOAT-DJANGO-DEBUG-01',
    repository: 'adeyosemanputra/pygoat',
    title: 'Django Production Security Misconfiguration (DEBUG = True & Hardcoded SECRET_KEY)',
    category: 'Insecure Configuration',
    kind: 'config_deployment',
    supportStatus: 'supported',
    file: 'pygoat/settings.py',
    lineRange: [22, 31],
    expectedCwe: 'CWE-489',
    expectedVulnFamilies: ['insecure-config'],
    expectedRuleIds: ['PY-INSECURE-CONFIG'],
    evidenceSource:
      'Verified in adeyosemanputra/pygoat@2aa4cc14f251 pygoat/settings.py:23,28 (hardcoded SECRET_KEY and DEBUG = True)',
    notes: 'Django settings.py enables DEBUG = True and hardcodes SECRET_KEY.',
  },
  {
    id: 'PYGOAT-FLASK-DEBUG-01',
    repository: 'adeyosemanputra/pygoat',
    title: 'Flask Debug Mode Enabled on 0.0.0.0 Binding',
    category: 'Insecure Configuration',
    kind: 'config_deployment',
    supportStatus: 'supported',
    file: 'dockerized_labs/command_injection_lab/app.py',
    lineRange: [58, 61],
    expectedCwe: 'CWE-489',
    expectedVulnFamilies: ['insecure-config'],
    expectedRuleIds: ['PY-INSECURE-CONFIG'],
    evidenceSource:
      'Verified in adeyosemanputra/pygoat@2aa4cc14f251 dockerized_labs/command_injection_lab/app.py:60 (app.run(host="0.0.0.0", port=5013, debug=True))',
    notes: 'Werkzeug interactive debugger exposed via debug=True.',
  },
  {
    id: 'PYGOAT-XSS-TEMPLATE-01',
    repository: 'adeyosemanputra/pygoat',
    title: 'Reflected XSS via Unescaped Jinja2 HTML Template Sink',
    category: 'XSS',
    kind: 'unsupported',
    supportStatus: 'unsupported',
    unsupportedReason:
      'Python view passes query to render_template("lab1.html", query=q); the unsafe unescaping occurs inside the Jinja2 .html template file, which is outside Phase 9 Python AST analysis.',
    file: 'dockerized_labs/xss_lab/app.py',
    lineRange: [41, 56],
    expectedCwe: 'CWE-79',
    expectedVulnFamilies: ['xss'],
    expectedRuleIds: ['PY-XSS'],
    evidenceSource:
      'Verified in adeyosemanputra/pygoat@2aa4cc14f251 dockerized_labs/xss_lab/app.py:43-55 (uses render_template; vulnerability lives in Jinja template)',
    notes: 'Honestly excluded from Phase 9 Python AST recall because HTML/Jinja2 template AST parsing is out of scope.',
  },
  {
    id: 'PYGOAT-XXE-01',
    repository: 'adeyosemanputra/pygoat',
    title: 'XML External Entity (XXE) Lab',
    category: 'XXE',
    kind: 'unsupported',
    supportStatus: 'unsupported',
    unsupportedReason:
      'XXE parser configuration rules are outside the Phase 9 Python vulnerability matrix (Rules A–L + IDOR/BOLA).',
    file: 'dockerized_labs/xxe_lab/app.py',
    expectedCwe: 'CWE-611',
    expectedVulnFamilies: ['xxe'],
    expectedRuleIds: [],
    evidenceSource:
      'Verified in adeyosemanputra/pygoat@2aa4cc14f251 dockerized_labs/xxe_lab/app.py',
    notes: 'Tracked as a Phase 10 expansion candidate.',
  },
  {
    id: 'PYGOAT-COOKIE-AUTH-01',
    repository: 'adeyosemanputra/pygoat',
    title: 'Broken Access Control via Client-Controlled admin=1 Cookie',
    category: 'Auth & Authz',
    kind: 'business_logic',
    supportStatus: 'unsupported',
    unsupportedReason:
      'Trusting a raw client cookie value ("admin" == "1") as an authorization decision is a semantic business-logic flaw outside static taint / object-level BOLA rules.',
    file: 'dockerized_labs/broken_access_lab/main.py',
    lineRange: [33, 62],
    expectedCwe: 'CWE-639',
    expectedVulnFamilies: ['idor-bola'],
    expectedRuleIds: [],
    evidenceSource:
      'Verified in adeyosemanputra/pygoat@2aa4cc14f251 dockerized_labs/broken_access_lab/main.py:35,60 (if request.cookies.get("admin") == "1")',
    notes: 'Excluded honestly as semantic business logic.',
  },

  // =========================================================================
  // 2. Vulnerable Flask App (we45/Vulnerable-Flask-App @ b6a4f97afd46)
  // =========================================================================
  {
    id: 'VFA-SSTI-01',
    repository: 'we45/Vulnerable-Flask-App',
    title: 'Server-Side Template Injection via render_template_string() with request.url',
    category: 'SSTI',
    kind: 'static_detectable',
    supportStatus: 'supported',
    file: 'app/app.py',
    lineRange: [101, 115],
    expectedCwe: 'CWE-1336',
    expectedVulnFamilies: ['ssti'],
    expectedRuleIds: ['PY-SSTI'],
    evidenceSource:
      'Verified in we45/Vulnerable-Flask-App@b6a4f97afd46 app/app.py:102-114 (template = "...%s..." % request.url -> render_template_string(template, ...))',
    notes: '404 error handler formats request.url directly into a Jinja2 template string.',
  },
  {
    id: 'VFA-SQLI-01',
    repository: 'we45/Vulnerable-Flask-App',
    title: 'SQL Injection via %-Formatted SQL Passed to db.engine.execute()',
    category: 'SQL Injection',
    kind: 'static_detectable',
    supportStatus: 'supported',
    file: 'app/app.py',
    lineRange: [255, 268],
    expectedCwe: 'CWE-89',
    expectedVulnFamilies: ['sql-injection'],
    expectedRuleIds: ['PY-SQL-INJECTION'],
    evidenceSource:
      'Verified in we45/Vulnerable-Flask-App@b6a4f97afd46 app/app.py:255-265 (search_term = request.json["search"] -> "SELECT ... \'%s\'" % search_term -> db.engine.execute(str_query))',
    notes: 'SQLAlchemy raw engine.execute() with %-formatted untrusted JSON input.',
  },
  {
    id: 'VFA-YAML-01',
    repository: 'we45/Vulnerable-Flask-App',
    title: 'Unsafe Deserialization via yaml.load() Without SafeLoader on Uploaded File',
    category: 'Unsafe Deserialization',
    kind: 'static_detectable',
    supportStatus: 'supported',
    file: 'app/app.py',
    lineRange: [315, 331],
    expectedCwe: 'CWE-502',
    expectedVulnFamilies: ['unsafe-deserialization'],
    expectedRuleIds: ['PY-UNSAFE-DESER'],
    evidenceSource:
      'Verified in we45/Vulnerable-Flask-App@b6a4f97afd46 app/app.py:318-329 (uploaded file saved, read, and passed to yaml.load(y) without SafeLoader)',
    notes: 'Unrestricted PyYAML deserialization.',
  },
  {
    id: 'VFA-IDOR-01',
    repository: 'we45/Vulnerable-Flask-App',
    title: 'Broken Object-Level Authorization (IDOR) on /get/<cust_id> Customer Record Lookup',
    category: 'IDOR / BOLA',
    kind: 'static_detectable',
    supportStatus: 'supported',
    file: 'app/app.py',
    lineRange: [221, 240],
    expectedCwe: 'CWE-639',
    expectedVulnFamilies: ['idor-bola'],
    expectedRuleIds: ['PY-IDOR-BOLA'],
    evidenceSource:
      'Verified in we45/Vulnerable-Flask-App@b6a4f97afd46 app/app.py:221-237 (@app.route("/get/<cust_id>") fetches Customer.query.get(cust_id) with unverified token and no ownership check)',
    notes: 'Returns sensitive customer record including credit card number without owner verification.',
  },
  {
    id: 'VFA-XXE-DOCX-01',
    repository: 'we45/Vulnerable-Flask-App',
    title: 'XXE via Uploaded DOCX Parsing in /xxe_uploader',
    category: 'XXE',
    kind: 'unsupported',
    supportStatus: 'unsupported',
    unsupportedReason:
      'Library-internal XML external entity parsing inside python-docx Document() is outside Phase 9 static Python rules.',
    file: 'app/app.py',
    lineRange: [290, 308],
    expectedCwe: 'CWE-611',
    expectedVulnFamilies: ['xxe'],
    expectedRuleIds: [],
    evidenceSource:
      'Verified in we45/Vulnerable-Flask-App@b6a4f97afd46 app/app.py:290-305 (Document(file_path))',
    notes: 'Excluded honestly from Phase 9 static recall.',
  },
];

export function getPythonGroundTruthForRepository(fullName: string): BenchmarkGroundTruthCase[] {
  const lower = fullName.toLowerCase();
  return PYTHON_BENCHMARK_GROUND_TRUTH.filter((c) => c.repository.toLowerCase() === lower);
}

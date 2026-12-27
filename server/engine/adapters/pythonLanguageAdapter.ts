/**
 * Phase 9 — Python Security Language Adapter.
 *
 * Implements `SecurityLanguageAdapter` by orchestrating:
 *   1. Python file discovery (.py + Python manifests/lockfiles)
 *   2. Safe Python 3 stdlib AST parsing (`pythonAstParser.ts` + `pyAstBridge.py`)
 *   3. Project-level Python module graph, symbol index & Flask/Django/FastAPI discovery
 *   4. Inter-procedural cross-file taint analysis & Rules A–L (`pythonTaintAnalyzer.ts`)
 *   5. Cross-file authentication & IDOR/BOLA modeling (`pythonAuthAnalyzer.ts`)
 *   6. Safe Python dependency inventory parsing (`pythonDependencyInventory.ts`)
 *   7. Structured Python `LanguageCompletenessReport`
 */

import type {
  EngineExecutionRecord,
  IngestedFile,
  LanguageCompletenessReport,
} from '../../../shared/types';
import { parsePythonFiles } from '../python/pythonAstParser';
import { runPythonAuthAnalysis } from '../python/pythonAuthAnalyzer';
import { runPythonStructuralAnalysis } from '../python/pythonStructuralAnalyzer';
import {
  buildPythonDependencyInventory,
  enrichPythonDependencyInventoryWithOsv,
} from '../python/pythonDependencyInventory';
import { buildPythonProjectGraph } from '../python/pythonModuleGraph';
import { runPythonTaintAnalysis } from '../python/pythonTaintAnalyzer';
import { runPythonTemplateAnalysis } from '../python/pythonTemplateAnalyzer';
import { runPythonXxeAnalysis } from '../python/pythonXxeAnalyzer';
import type {
  LanguageAdapterCapabilities,
  LanguageAdapterContext,
  LanguageAdapterRunResult,
  SecurityLanguageAdapter,
} from './languageAdapter';

export const PYTHON_ADAPTER_CAPABILITIES: LanguageAdapterCapabilities = {
  adapterId: 'python-adapter',
  languageId: 'python',
  displayName: 'Python',
  fileExtensions: ['.py', '.j2', '.jinja', '.jinja2'],
  manifestFiles: [
    'requirements.txt',
    'pyproject.toml',
    'poetry.lock',
    'Pipfile',
    'Pipfile.lock',
    'uv.lock',
  ],
  supportedLanguageVersion: 'Python 3.8 – 3.13 (stdlib ast.parse in isolated -I mode)',
  supportedFrameworks: [
    'Flask',
    'Django',
    'Django REST Framework',
    'FastAPI',
    'Jinja2',
    'Django Templates',
    'General Python',
  ],
  supportedSourcePatterns: [
    'Flask: request.args, request.form, request.values, request.json, request.get_json(), request.data, request.headers, request.cookies, request.files, route path params',
    'Django: request.GET, request.POST, request.body, request.META, request.COOKIES, request.FILES, DRF request.data / request.query_params, URL params',
    'FastAPI: Query/Path/Body/Form/Header/Cookie/File/UploadFile, Pydantic model params, Request object inputs',
    'General Python: cross-file helper arguments, return values, class attributes, external HTTP XML feeds, and stdin input()',
  ],
  supportedSinks: [
    'Command Injection: os.system, os.popen, subprocess.run/Popen/call/check_output/check_call',
    'SQL Injection: cursor.execute/executemany, SQLAlchemy text(), Django .raw()/.extra()/RawSQL(), cross-file SQL string builders & .format()/.format_map()/%/+',
    'NoSQL Injection: PyMongo / Motor find/find_one/update_one/delete_one/aggregate',
    'SSRF: requests.*, httpx.*, aiohttp.*, urllib.request.urlopen',
    'Path Traversal & Uploads: open(), pathlib.Path, send_file, FileResponse, upload.save()',
    'Unsafe Deserialization & Code Exec: pickle.load/loads, unsafe yaml.load, eval/exec/compile',
    'SSTI & Template XSS: render_template_string, jinja2.Template, from_string, Jinja2 & Django Templates (|safe, autoescape off, Environment(autoescape=False), Markup/mark_safe/SafeString, URL/JS/CSS/unquoted-attr contexts, extends/include/macros)',
    'XXE & Unsafe XML Parsing: lxml.etree, xml.sax, xml.etree.ElementTree, xml.dom.minidom, xml.dom.pulldom, xml.parsers.expat (with defusedxml & hardened parser recognition)',
    'Open Redirect & Config: redirect, HttpResponseRedirect, RedirectResponse, DEBUG=True, ALLOWED_HOSTS=["*"], wildcard CORS+creds, cookie flags',
    'Authorization / IDOR: Flask/Django/FastAPI route-to-repository resource access modeling',
  ],
  supportedVulnerabilityCategories: [
    'Command Injection',
    'SQL Injection',
    'NoSQL Injection',
    'Server-Side Request Forgery (SSRF)',
    'Path Traversal',
    'Unsafe Deserialization',
    'Dynamic Code Execution',
    'Server-Side Template Injection (SSTI)',
    'Cross-Site Scripting (XSS)',
    'XML External Entity (XXE)',
    'Open Redirect',
    'Insecure File Upload',
    'Insecure Configuration',
    'Broken Object Level Authorization (IDOR / BOLA)',
  ],
  crossFileAnalysis: true,
  unsupportedConstructs: [
    'Dynamic importlib.import_module() with non-literal runtime module names',
    'Metaclass / __getattr__ / runtime monkey-patching and exec()-generated symbols',
    'Dynamic decorator factories whose inner wrapper mutates request/auth state indirectly',
    'Dynamic runtime template paths (`render_template(var)`) and custom Jinja2/Django template loaders',
    'Dynamic runtime XML parser kwargs (`XMLParser(**cfg)`) resolved only from external config/env',
    'External WSGI/ASGI gateway middleware, database row-level security, and runtime env-var overrides',
  ],
};

const UNMODELLED_WEB_MODULES = new Set([
  'tornado', 'bottle', 'pyramid', 'falcon', 'cherrypy', 'sanic', 'quart', 'litestar', 'starlette', 'web',
]);

export class PythonLanguageAdapter implements SecurityLanguageAdapter {
  readonly capabilities = PYTHON_ADAPTER_CAPABILITIES;

  selectFiles(files: IngestedFile[]): IngestedFile[] {
    return files.filter((f) => f.path.toLowerCase().endsWith('.py'));
  }

  async analyze(ctx: LanguageAdapterContext): Promise<LanguageAdapterRunResult> {
    const start = Date.now();
    const pyFiles = this.selectFiles(ctx.files);
    const rawDepInventory = buildPythonDependencyInventory(ctx.files);
    const depInventory = await enrichPythonDependencyInventoryWithOsv(rawDepInventory, {
      onlineLookup:
        Boolean(ctx.onlinePyPiOsvLookup) && process.env.SENTINEL_OFFLINE_MODE !== 'true',
    });

    // A requested advisory lookup that failed must surface as a failed engine, not as "no advisories".
    const lookup = depInventory?.advisoryLookup;
    const advisoryFailure: EngineExecutionRecord[] =
      lookup?.mode === 'online_osv' && !lookup.completed
        ? [{
            id: 'python-pypi-osv',
            name: 'OSV.dev PyPI Advisory Lookup',
            layer: 'Python Adapter (Dependencies)',
            status: 'failed',
            filesAnalyzed: 0,
            findingsProduced: 0,
            durationMs: 0,
            notes: lookup.error || 'PyPI advisory lookup did not complete.',
          }]
        : [];

    if (pyFiles.length === 0) {
      const completeness: LanguageCompletenessReport = {
        language: this.capabilities.displayName,
        adapterId: this.capabilities.adapterId,
        status: 'skipped',
        supportedLanguageVersion: this.capabilities.supportedLanguageVersion,
        supportedFrameworks: this.capabilities.supportedFrameworks,
        detectedFrameworks: [],
        supportedCategories: this.capabilities.supportedVulnerabilityCategories,
        filesDiscovered: 0,
        filesParsedSuccessfully: 0,
        filesParsedUnsuccessfully: 0,
        filesFullyAnalyzed: 0,
        filesPartiallyAnalyzed: 0,
        modulesResolved: 0,
        modulesUnresolved: 0,
        functionsAnalyzed: 0,
        routesAnalyzed: 0,
        crossFileFlowsFollowed: 0,
        flowsSkippedDueToBudgets: 0,
        unresolvedAuthHelpers: 0,
        findingsSuppressedBySanitizer: 0,
        templatesDiscovered: 0,
        templatesParsedSuccessfully: 0,
        templatesParsedUnsuccessfully: 0,
        templateInheritanceResolved: 0,
        unresolvedDynamicTemplates: 0,
        xmlParsersAnalyzed: 0,
        unresolvedXmlConfigs: 0,
        unsupportedConstructs: this.capabilities.unsupportedConstructs,
        parserFailures: [],
        budgetExhaustionReasons: [],
        completenessStatement: 'No Python (.py) source files were discovered in this repository.',
      };
      return {
        adapterId: this.capabilities.adapterId,
        languageId: this.capabilities.languageId,
        detections: [],
        engineRecords: [...advisoryFailure],
        completeness,
        detectedFrameworks: [],
        detectedDatabases: [],
        detectedAuthMechanisms: [],
        routes: [],
        dependencyInventory: depInventory,
        limitations: [],
      };
    }

    // Frontend-only mode skips Python backend AST analysis transparently
    if (ctx.mode === 'frontend') {
      const completeness: LanguageCompletenessReport = {
        language: this.capabilities.displayName,
        adapterId: this.capabilities.adapterId,
        status: 'skipped',
        supportedLanguageVersion: this.capabilities.supportedLanguageVersion,
        supportedFrameworks: this.capabilities.supportedFrameworks,
        detectedFrameworks: [],
        supportedCategories: this.capabilities.supportedVulnerabilityCategories,
        filesDiscovered: pyFiles.length,
        filesParsedSuccessfully: 0,
        filesParsedUnsuccessfully: 0,
        filesFullyAnalyzed: 0,
        filesPartiallyAnalyzed: 0,
        modulesResolved: 0,
        modulesUnresolved: 0,
        functionsAnalyzed: 0,
        routesAnalyzed: 0,
        crossFileFlowsFollowed: 0,
        flowsSkippedDueToBudgets: 0,
        unresolvedAuthHelpers: 0,
        findingsSuppressedBySanitizer: 0,
        templatesDiscovered: 0,
        templatesParsedSuccessfully: 0,
        templatesParsedUnsuccessfully: 0,
        templateInheritanceResolved: 0,
        unresolvedDynamicTemplates: 0,
        xmlParsersAnalyzed: 0,
        unresolvedXmlConfigs: 0,
        unsupportedConstructs: this.capabilities.unsupportedConstructs,
        parserFailures: [],
        budgetExhaustionReasons: [],
        completenessStatement: `Skipped ${pyFiles.length} Python file(s) because scan mode is set to 'frontend'.`,
      };
      return {
        adapterId: this.capabilities.adapterId,
        languageId: this.capabilities.languageId,
        detections: [],
        engineRecords: [
          {
            id: 'python-ast-taint',
            name: 'Python AST & Cross-File Taint Engine',
            layer: 'Python Adapter (AST + Taint + Auth + Templates + XXE)',
            status: 'skipped',
            filesAnalyzed: 0,
            findingsProduced: 0,
            durationMs: Date.now() - start,
            notes: `Skipped ${pyFiles.length} Python file(s) in frontend-only scan mode.`,
          },
        ],
        completeness,
        detectedFrameworks: [],
        detectedDatabases: [],
        detectedAuthMechanisms: [],
        routes: [],
        dependencyInventory: depInventory,
        limitations: [
          `Python analysis skipped for ${pyFiles.length} .py file(s) because scan mode is 'frontend'.`,
        ],
      };
    }

    // Step 1: Parse all Python files via safe Python 3 stdlib ast.parse bridge
    const parseResult = await parsePythonFiles(pyFiles, ctx.signal);
    if (!parseResult.runtime.available) {
      const reason = parseResult.runtime.reason || 'Python 3.8+ runtime unavailable.';
      const completeness: LanguageCompletenessReport = {
        language: this.capabilities.displayName,
        adapterId: this.capabilities.adapterId,
        status: 'unavailable',
        supportedLanguageVersion: this.capabilities.supportedLanguageVersion,
        supportedFrameworks: this.capabilities.supportedFrameworks,
        detectedFrameworks: [],
        supportedCategories: this.capabilities.supportedVulnerabilityCategories,
        filesDiscovered: pyFiles.length,
        filesParsedSuccessfully: 0,
        filesParsedUnsuccessfully: pyFiles.length,
        filesFullyAnalyzed: 0,
        filesPartiallyAnalyzed: 0,
        modulesResolved: 0,
        modulesUnresolved: 0,
        functionsAnalyzed: 0,
        routesAnalyzed: 0,
        crossFileFlowsFollowed: 0,
        flowsSkippedDueToBudgets: 0,
        unresolvedAuthHelpers: 0,
        findingsSuppressedBySanitizer: 0,
        templatesDiscovered: 0,
        templatesParsedSuccessfully: 0,
        templatesParsedUnsuccessfully: 0,
        templateInheritanceResolved: 0,
        unresolvedDynamicTemplates: 0,
        xmlParsersAnalyzed: 0,
        unresolvedXmlConfigs: 0,
        unsupportedConstructs: this.capabilities.unsupportedConstructs,
        parserFailures: [{ file: '<runtime>', message: reason }],
        budgetExhaustionReasons: [],
        completenessStatement: `Python AST analysis unavailable for ${pyFiles.length} file(s): ${reason}`,
      };
      return {
        adapterId: this.capabilities.adapterId,
        languageId: this.capabilities.languageId,
        detections: [],
        engineRecords: [
          {
            id: 'python-ast-taint',
            name: 'Python AST & Cross-File Taint Engine',
            layer: 'Python Adapter (AST + Taint + Auth + Templates + XXE)',
            status: 'unavailable',
            filesAnalyzed: 0,
            findingsProduced: 0,
            durationMs: Date.now() - start,
            notes: reason,
          },
        ],
        completeness,
        detectedFrameworks: [],
        detectedDatabases: [],
        detectedAuthMechanisms: [],
        routes: [],
        dependencyInventory: depInventory,
        limitations: [`Python AST analysis unavailable: ${reason}`],
      };
    }

    const parsedOk = parseResult.parsedFiles.filter((f) => f.ok);
    const parsedFailed = parseResult.parsedFiles.filter((f) => !f.ok);

    // Step 2: Project-level module graph, symbol index & framework discovery
    const graph = buildPythonProjectGraph(parseResult.parsedFiles, ctx.files);

    // Step 3: Cross-file taint engine + Rules A–L
    const taintResult = runPythonTaintAnalysis(graph);

    // A web framework whose request inputs Sentinel cannot see means nothing was traced: never a pass.
    const unmodelled =
      graph.routes.length === 0 && taintResult.requestSourcesSeen === 0
        ? Array.from(
            new Set(
              Array.from(graph.modules.values()).flatMap((m) =>
                Array.from(m.imports.values())
                  .map((i) => i.rawModule.split('.')[0])
                  .filter((name) => UNMODELLED_WEB_MODULES.has(name)),
              ),
            ),
          )
        : [];
    const unmodelledNote =
      unmodelled.length > 0
        ? ` No request entry points were recognized for ${unmodelled.join(', ')}; request data flow was not analyzed.`
        : '';

    // Step 4: Cross-file authentication & IDOR/BOLA analysis
    const authResult = runPythonAuthAnalysis(graph);

    // Rules that need no request flow (secrets, weak crypto, built SQL, secrets in logs, access defaults)
    const structural = runPythonStructuralAnalysis(graph, [...taintResult.detections, ...authResult.detections], taintResult.clearedSql);

    // Step 5 (Phase 10): Dedicated Python Template Security Analyzer (Jinja2 & Django Templates)
    let templateResult: ReturnType<typeof runPythonTemplateAnalysis> = {
      detections: [],
      templatesDiscovered: 0,
      templatesParsedSuccessfully: 0,
      templatesParsedUnsuccessfully: 0,
      templateInheritanceResolved: 0,
      unresolvedDynamicTemplates: 0,
      findingsSuppressedBySanitizer: 0,
      parseFailures: [],
      budgetExhaustionReasons: [],
      timingsMs: {
        discoveryMs: 0,
        parsingMs: 0,
        inheritanceAndTaintMs: 0,
        totalTemplateMs: 0,
      },
    };
    try {
      templateResult = runPythonTemplateAnalysis(ctx.files, graph);
    } catch (err) {
      templateResult.budgetExhaustionReasons.push(
        `Template security analyzer recovered from an unexpected error: ${(err as Error).message}`,
      );
    }

    // Step 6 (Phase 10): Dedicated Python XXE & Unsafe XML Parsing Analyzer
    let xxeResult = {
      detections: [] as ReturnType<typeof runPythonXxeAnalysis>['detections'],
      xmlParsersAnalyzed: 0,
      unresolvedXmlConfigs: 0,
      findingsSuppressedBySanitizer: 0,
      xxeDurationMs: 0,
      budgetExhaustionReasons: [] as string[],
    };
    try {
      xxeResult = runPythonXxeAnalysis(graph, taintResult.tracedPayloads, ctx.files);
    } catch (err) {
      xxeResult.budgetExhaustionReasons.push(
        `XXE analyzer recovered from an unexpected error: ${(err as Error).message}`,
      );
    }

    const allDetections = [
      ...taintResult.detections,
      ...authResult.detections,
      ...structural,
      ...templateResult.detections,
      ...xxeResult.detections,
    ];
    const totalMs = Date.now() - start;

    const parserFailures = [
      ...parsedFailed.map((f) => ({
        file: f.path,
        line: f.error?.line,
        message: f.error ? `${f.error.type}: ${f.error.message}` : 'Unknown parse error',
      })),
      ...templateResult.parseFailures.map((pf) => ({
        file: pf.file,
        message: `Template parse error: ${pf.message}`,
      })),
    ];

    const allBudgetReasons = Array.from(
      new Set([
        ...taintResult.budgetExhaustionReasons,
        ...templateResult.budgetExhaustionReasons,
        ...xxeResult.budgetExhaustionReasons,
      ]),
    );

    // Dynamic imports, dynamic template names and dynamic XML options are ordinary Python: they are
    // disclosed as limitations below, but they do not mean an engine failed to finish.
    const hasPartialSignals =
      parsedFailed.length > 0 ||
      taintResult.flowsSkippedDueToBudgets > 0 ||
      unmodelled.length > 0;

    const status: EngineExecutionRecord['status'] =
      parsedOk.length === 0 ? 'failed' : hasPartialSignals ? 'partial' : 'executed';

    const detectedTemplateEngines = Array.from(
      new Set(
        templateResult.detections
          .map((d) => d.templateMetadata?.engine)
          .filter((e): e is 'Jinja2' | 'Django Templates' => e === 'Jinja2' || e === 'Django Templates'),
      ),
    );

    const detectedFwNames = Array.from(
      new Set([...graph.detectedFrameworks.map((fw) => fw.name), ...detectedTemplateEngines]),
    );
    const runtimeLabel = parseResult.runtime.version ? `Python ${parseResult.runtime.version}` : 'Python 3';

    const templateSummaryPart =
      templateResult.templatesDiscovered > 0
        ? `, parsed ${templateResult.templatesParsedSuccessfully}/${templateResult.templatesDiscovered} template(s) (${templateResult.templateInheritanceResolved} extends/include resolved)`
        : '';
    const xxeSummaryPart =
      xxeResult.xmlParsersAnalyzed > 0
        ? `, analyzed ${xxeResult.xmlParsersAnalyzed} XML parser call(s)`
        : '';

    const completenessStatement =
      `Analyzed ${parsedOk.length}/${pyFiles.length} Python file(s) using ${runtimeLabel} stdlib AST` +
      (detectedFwNames.length > 0 ? ` (${detectedFwNames.join(', ')})` : '') +
      `; resolved ${graph.modulesResolved} local import(s) (${graph.modulesUnresolved} unresolved), indexed ${graph.functionsIndexed} function(s), traced ${taintResult.crossFileFlowsFollowed} cross-file flow(s), analyzed ${authResult.routesAnalyzed} route(s)${templateSummaryPart}${xxeSummaryPart}.` +
      (parsedFailed.length > 0 ? ` ${parsedFailed.length} Python file(s) had syntax/parse errors.` : '') +
      (templateResult.templatesParsedUnsuccessfully > 0
        ? ` ${templateResult.templatesParsedUnsuccessfully} template(s) had parse errors.`
        : '') +
      (templateResult.unresolvedDynamicTemplates > 0
        ? ` ${templateResult.unresolvedDynamicTemplates} dynamic template reference(s) could not be resolved statically.`
        : '') +
      (xxeResult.unresolvedXmlConfigs > 0
        ? ` ${xxeResult.unresolvedXmlConfigs} XML parser configuration(s) could not be statically resolved.`
        : '') +
      (taintResult.flowsSkippedDueToBudgets > 0
        ? ` ${taintResult.flowsSkippedDueToBudgets} flow(s) skipped due to static analysis budgets.`
        : '') +
      unmodelledNote;

    const completeness: LanguageCompletenessReport = {
      language: this.capabilities.displayName,
      adapterId: this.capabilities.adapterId,
      status,
      supportedLanguageVersion: this.capabilities.supportedLanguageVersion,
      runtimeVersion: runtimeLabel,
      supportedFrameworks: this.capabilities.supportedFrameworks,
      detectedFrameworks: detectedFwNames,
      supportedCategories: this.capabilities.supportedVulnerabilityCategories,
      filesDiscovered: pyFiles.length,
      filesParsedSuccessfully: parsedOk.length,
      filesParsedUnsuccessfully: parsedFailed.length,
      filesFullyAnalyzed: parsedOk.filter((f) => !f.depthTruncated).length,
      filesPartiallyAnalyzed: parsedOk.filter((f) => f.depthTruncated).length,
      modulesResolved: graph.modulesResolved,
      modulesUnresolved: graph.modulesUnresolved,
      functionsAnalyzed: Math.max(taintResult.functionsAnalyzed, graph.functionsIndexed),
      routesAnalyzed: authResult.routesAnalyzed,
      crossFileFlowsFollowed: taintResult.crossFileFlowsFollowed,
      flowsSkippedDueToBudgets: taintResult.flowsSkippedDueToBudgets,
      unresolvedAuthHelpers: authResult.unresolvedAuthHelpers,
      findingsSuppressedBySanitizer:
        taintResult.findingsSuppressedBySanitizer +
        authResult.findingsSuppressedByOwnershipCheck +
        templateResult.findingsSuppressedBySanitizer +
        xxeResult.findingsSuppressedBySanitizer,
      templatesDiscovered: templateResult.templatesDiscovered,
      templatesParsedSuccessfully: templateResult.templatesParsedSuccessfully,
      templatesParsedUnsuccessfully: templateResult.templatesParsedUnsuccessfully,
      templateInheritanceResolved: templateResult.templateInheritanceResolved,
      unresolvedDynamicTemplates: templateResult.unresolvedDynamicTemplates,
      xmlParsersAnalyzed: xxeResult.xmlParsersAnalyzed,
      unresolvedXmlConfigs: xxeResult.unresolvedXmlConfigs,
      unsupportedConstructs: this.capabilities.unsupportedConstructs,
      parserFailures,
      budgetExhaustionReasons: allBudgetReasons,
      stageTimingsMs: {
        parsingMs: parseResult.parseDurationMs,
        indexingMs: graph.indexingMs,
        taintAnalysisMs: taintResult.taintDurationMs,
        authAnalysisMs: authResult.authDurationMs,
        templateAnalysisMs: templateResult.timingsMs.totalTemplateMs,
        xxeAnalysisMs: xxeResult.xxeDurationMs,
        totalPythonMs: totalMs,
      },
      completenessStatement,
    };

    const limitations: string[] = [];
    if (unmodelledNote) limitations.push(unmodelledNote.trim());
    if (parsedFailed.length > 0) {
      limitations.push(
        `${parsedFailed.length} Python file(s) failed AST parsing (e.g., Python 2 syntax or malformed source) and were skipped safely without crashing the scan.`,
      );
    }
    const recovered = parseResult.parsedFiles.filter((f) => f.recovered).length;
    if (recovered > 0) {
      limitations.push(`${recovered} Python file(s) have lines that do not parse (e.g., Python 2 syntax); those lines were skipped and the rest analyzed.`);
    }
    if (graph.dynamicImportsUnresolved > 0) {
      limitations.push(
        `${graph.dynamicImportsUnresolved} dynamic Python import(s) (importlib/__import__) could not be statically resolved.`,
      );
    }
    if (templateResult.templatesParsedUnsuccessfully > 0) {
      limitations.push(
        `${templateResult.templatesParsedUnsuccessfully} template file(s) had syntax/parse issues and were skipped safely.`,
      );
    }
    if (templateResult.unresolvedDynamicTemplates > 0) {
      limitations.push(
        `${templateResult.unresolvedDynamicTemplates} template render call(s) used dynamic template paths that could not be statically resolved to a template file.`,
      );
    }
    if (xxeResult.unresolvedXmlConfigs > 0) {
      limitations.push(
        `${xxeResult.unresolvedXmlConfigs} XML parser call(s) used dynamic or non-constant parser configurations and were flagged for manual review rather than confirmed.`,
      );
    }
    if (depInventory && depInventory.entries.length > 0) {
      if (depInventory.advisoryLookup?.mode === 'online_osv' && depInventory.advisoryLookup.completed) {
        limitations.push(
          `Python dependency inventory parsed ${depInventory.entries.length} package(s) and queried OSV.dev (PyPI) for ${depInventory.advisoryLookup.queriedPackages} exact resolved version(s) (${depInventory.advisoryLookup.skippedUnresolvedConstraints} unresolved constraint(s) skipped).`,
        );
      } else {
        limitations.push(
          `Python dependency inventory parsed ${depInventory.entries.length} package(s) from ${depInventory.manifestFiles.length + depInventory.lockfiles.length} manifest/lockfile(s); PyPI OSV advisory lookup is offline by default (not queried unless explicitly enabled).`,
        );
      }
    }

    const engineRecords: EngineExecutionRecord[] = [
      ...advisoryFailure,
      {
        id: 'python-ast-taint',
        name: 'Python AST & Cross-File Taint Engine',
        layer: 'Python Adapter (AST + Taint + Auth)',
        status,
        filesAnalyzed: parsedOk.length,
        findingsProduced: taintResult.detections.length + structural.length + authResult.detections.length,
        durationMs: parseResult.parseDurationMs + graph.indexingMs + taintResult.taintDurationMs + authResult.authDurationMs,
        notes: completenessStatement,
      },
      {
        id: 'python-template-security',
        name: 'Python Template Security Analyzer (Jinja2 / Django)',
        layer: 'Python Adapter (Templates)',
        status:
          templateResult.templatesDiscovered === 0
            ? 'skipped'
            : templateResult.templatesParsedUnsuccessfully > 0
              ? 'partial'
              : 'executed',
        filesAnalyzed: templateResult.templatesParsedSuccessfully,
        findingsProduced: templateResult.detections.length,
        durationMs: templateResult.timingsMs.totalTemplateMs,
        notes:
          templateResult.templatesDiscovered > 0
            ? `Parsed ${templateResult.templatesParsedSuccessfully}/${templateResult.templatesDiscovered} template(s), resolved ${templateResult.templateInheritanceResolved} extends/include link(s), produced ${templateResult.detections.length} finding(s).`
            : 'No Jinja2 or Django template files discovered.',
      },
      {
        id: 'python-xxe-security',
        name: 'Python XXE & XML Parser Analyzer',
        layer: 'Python Adapter (XXE)',
        status:
          xxeResult.xmlParsersAnalyzed === 0 ? 'skipped' : 'executed',
        filesAnalyzed: parsedOk.length,
        findingsProduced: xxeResult.detections.length,
        durationMs: xxeResult.xxeDurationMs,
        notes:
          xxeResult.xmlParsersAnalyzed > 0
            ? `Analyzed ${xxeResult.xmlParsersAnalyzed} XML parser call(s) (${xxeResult.unresolvedXmlConfigs} unresolved config(s)), produced ${xxeResult.detections.length} finding(s).`
            : 'No Python XML parser invocations detected.',
      },
    ];

    const detectedFrameworks = [
      ...graph.detectedFrameworks,
      ...detectedTemplateEngines
        .filter((name) => !graph.detectedFrameworks.some((fw) => fw.name === name))
        .map((name) => ({ name, layer: 'fullstack' as const })),
    ];

    return {
      adapterId: this.capabilities.adapterId,
      languageId: this.capabilities.languageId,
      detections: allDetections,
      engineRecords,
      completeness,
      detectedFrameworks,
      detectedDatabases: graph.detectedDatabases,
      detectedAuthMechanisms: graph.detectedAuthMechanisms,
      routes: graph.detectedRoutes,
      dependencyInventory: depInventory,
      limitations,
    };
  }
}


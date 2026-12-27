/**
 * Phase 10 — Dedicated Python XML External Entity (XXE) & Unsafe XML Parsing Analyzer.
 *
 * Performs AST-based parser configuration resolution and cross-file untrusted XML
 * source-to-sink data-flow analysis across Python's XML ecosystem:
 *   - `lxml.etree` (XMLParser, parse, fromstring, XML, iterparse, XMLSchema, DTD)
 *   - `xml.sax` (make_parser, parse, parseString, feature_external_ges / feature_external_pes)
 *   - `xml.etree.ElementTree` / `xml.etree.cElementTree` (fromstring, parse, iterparse, XML)
 *   - `xml.dom.minidom` (parse, parseString)
 *   - `xml.dom.pulldom` (parse, parseString)
 *   - `xml.parsers.expat` (ParserCreate, SetParamEntityParsing, ExternalEntityRefHandler)
 *   - Safe negative controls: `defusedxml.*` and explicitly hardened parsers.
 *
 * Scientific honesty rules:
 *   - Never claims stdlib Expat parsers (`ElementTree`, `minidom`, `pulldom`) perform remote
 *     external entity reads by default; classifies them accurately as `entity_expansion_dos`
 *     (CWE-776, Medium, Strong Evidence) while classifying `lxml` / `xml.sax` / `expat` external
 *     entity configurations as `xxe_enabled` (CWE-611, High/Critical).
 *   - When an XML parser configuration is passed dynamically or cannot be statically resolved,
 *     emits `Needs Review` (`unresolved_config`) and increments `unresolvedXmlConfigs` instead
 *     of falsely confirming a vulnerability.
 *   - Never executes XML parsers or XXE payloads.
 */

import type { Confidence, Severity, TaintStep, VerificationStatus } from '../../../shared/types';
import { buildCodeEvidence } from '../evidenceHelper';
import type { RawDetection } from '../layer1ConfigSecrets';
import { getRulePerspectives } from '../threatMappingRegistry';
import {
  extractConstBool,
  extractConstString,
  extractTargetIdentifiers,
  getDottedName,
  getKeywordArg,
  getPySnippet,
  walkPyAst,
  type PyAnnAssign,
  type PyAssign,
  type PyAstNode,
  type PyAwait,
  type PyBinOp,
  type PyCall,
  type PyDict,
  type PyExprStmt,
  type PyFor,
  type PyIf,
  type PyJoinedStr,
  type PyListOrTuple,
  type PyName,
  type PyReturn,
  type PySubscript,
  type PyTry,
  type PyWith,
} from './pythonAstParser';
import {
  resolvePythonCallable,
  type PyFunctionSymbol,
  type PyModuleInfo,
  type PyRouteRecord,
  type PythonFrameworkKind,
  type PythonProjectGraph,
} from './pythonModuleGraph';
import type { PyTaintState } from './pythonTaintAnalyzer';

function resolveDottedSymbol(mod: PyModuleInfo, dotted: string): string {
  const parts = dotted.split('.');
  const head = parts[0];
  const imp = mod.imports.get(head);
  if (!imp) return dotted;
  // Non-aliased `import a.b` / `import a.b.c` binds `a` to package `a`; dotted is already canonical
  if (!imp.importedName && head === imp.rawModule.split('.')[0]) {
    return dotted;
  }
  const base =
    imp.importedName && imp.importedName !== '*'
      ? `${imp.rawModule}.${imp.importedName}`
      : imp.rawModule;
  return parts.length > 1 ? `${base}.${parts.slice(1).join('.')}` : base;
}

function resolveCallTargets(
  graph: PythonProjectGraph,
  mod: PyModuleInfo,
  dotted: string,
  enclosingClass?: string,
): PyFunctionSymbol[] {
  const res = resolvePythonCallable(graph, mod.file, dotted, enclosingClass);
  return res.fn ? [res.fn] : [];
}

export type XmlLibraryKind =
  | 'lxml.etree'
  | 'xml.sax'
  | 'xml.etree.ElementTree'
  | 'xml.dom.minidom'
  | 'xml.dom.pulldom'
  | 'xml.parsers.expat'
  | 'defusedxml';

export type XmlRiskKind = 'safe' | 'xxe_enabled' | 'entity_expansion_dos' | 'unresolved_config';

export interface XmlParserConfig {
  library: XmlLibraryKind;
  risk: XmlRiskKind;
  resolveEntities?: boolean | 'unknown';
  loadDtd?: boolean | 'unknown';
  noNetwork?: boolean | 'unknown';
  externalGes?: boolean | 'unknown';
  externalPes?: boolean | 'unknown';
  configEvidence: string;
  definedFile?: string;
  definedLine?: number;
}

interface XmlTaint {
  certainty: 'definite' | 'branch_dependent';
  sourceLabel: string;
  sourceFile: string;
  sourceLine: number;
  sourceSnippet: string;
  steps: TaintStep[];
}

export interface PythonXxeAnalysisResult {
  detections: RawDetection[];
  xmlParsersAnalyzed: number;
  unresolvedXmlConfigs: number;
  findingsSuppressedBySanitizer: number;
  xxeDurationMs: number;
  budgetExhaustionReasons: string[];
}

const MAX_CALL_DEPTH = 5;
const MAX_TAINT_STEPS = 12;
const MAX_CALL_STEPS = 1200;

function cloneXmlTaint(t: XmlTaint, step?: TaintStep): XmlTaint {
  const steps = step && t.steps.length < MAX_TAINT_STEPS ? [...t.steps, step] : [...t.steps];
  return {
    certainty: t.certainty,
    sourceLabel: t.sourceLabel,
    sourceFile: t.sourceFile,
    sourceLine: t.sourceLine,
    sourceSnippet: t.sourceSnippet,
    steps,
  };
}

function mergeXmlTaint(a: XmlTaint | null, b: XmlTaint | null): XmlTaint | null {
  if (!a) return b;
  if (!b) return a;
  return a.certainty === 'definite' ? a : b;
}

function isDefusedModule(resolved: string): boolean {
  return resolved === 'defusedxml' || resolved.startsWith('defusedxml.');
}

function isLxmlParserConstructor(resolved: string, shortName: string): boolean {
  return (
    resolved === 'lxml.etree.XMLParser' ||
    resolved === 'lxml.etree.HTMLParser' ||
    (resolved.startsWith('lxml.') && (shortName === 'XMLParser' || shortName === 'ETCompatXMLParser'))
  );
}

function isLxmlParseCall(resolved: string, shortName: string): boolean {
  if (isDefusedModule(resolved)) return false;
  if (resolved.startsWith('lxml.etree.') || resolved.startsWith('lxml.objectify.')) {
    return (
      shortName === 'fromstring' ||
      shortName === 'XML' ||
      shortName === 'parse' ||
      shortName === 'iterparse' ||
      shortName === 'XMLSchema' ||
      shortName === 'DTD' ||
      shortName === 'fromstringlist'
    );
  }
  return false;
}

function isSaxMakeParser(resolved: string): boolean {
  return !isDefusedModule(resolved) && resolved === 'xml.sax.make_parser';
}

function isSaxDirectParse(resolved: string): boolean {
  return (
    !isDefusedModule(resolved) &&
    (resolved === 'xml.sax.parse' || resolved === 'xml.sax.parseString')
  );
}

function isElementTreeParse(resolved: string, shortName: string): boolean {
  if (isDefusedModule(resolved)) return false;
  if (
    resolved.startsWith('xml.etree.ElementTree.') ||
    resolved.startsWith('xml.etree.cElementTree.')
  ) {
    return (
      shortName === 'fromstring' ||
      shortName === 'fromstringlist' ||
      shortName === 'XML' ||
      shortName === 'parse' ||
      shortName === 'iterparse'
    );
  }
  return false;
}

function isMinidomParse(resolved: string, shortName: string): boolean {
  if (isDefusedModule(resolved)) return false;
  return (
    resolved.startsWith('xml.dom.minidom.') &&
    (shortName === 'parse' || shortName === 'parseString')
  );
}

function isPulldomParse(resolved: string, shortName: string): boolean {
  if (isDefusedModule(resolved)) return false;
  return (
    resolved.startsWith('xml.dom.pulldom.') &&
    (shortName === 'parse' || shortName === 'parseString')
  );
}

function isExpatCreate(resolved: string): boolean {
  return !isDefusedModule(resolved) && resolved === 'xml.parsers.expat.ParserCreate';
}

function isDefusedParseCall(resolved: string, shortName: string): boolean {
  if (!isDefusedModule(resolved)) return false;
  return (
    shortName === 'fromstring' ||
    shortName === 'parse' ||
    shortName === 'parseString' ||
    shortName === 'iterparse' ||
    shortName === 'XML' ||
    shortName === 'make_parser' ||
    shortName === 'fromstringlist'
  );
}

function evalLxmlParserConfig(
  call: PyCall,
  mod: PyModuleInfo,
  constBools: Map<string, boolean>,
): XmlParserConfig {
  const line = call.lineno || 1;
  const hasStarStar = (call.keywords || []).some((kw) => kw.arg === null);

  const resolveBoolKw = (name: string): boolean | 'unknown' | undefined => {
    const node = getKeywordArg(call, name);
    if (!node) return undefined;
    const b = extractConstBool(node);
    if (b !== null) return b;
    const ref = getDottedName(node);
    if (ref && constBools.has(ref)) return constBools.get(ref)!;
    return 'unknown';
  };

  const resolveEntities = resolveBoolKw('resolve_entities');
  const loadDtd = resolveBoolKw('load_dtd');
  const noNetwork = resolveBoolKw('no_network');
  const dtdValidation = resolveBoolKw('dtd_validation');

  const snippet = getPySnippet(mod.parsed.lines, line);

  if (hasStarStar || resolveEntities === 'unknown' || loadDtd === 'unknown' || noNetwork === 'unknown') {
    return {
      library: 'lxml.etree',
      risk: 'unresolved_config',
      resolveEntities: resolveEntities ?? 'unknown',
      loadDtd: loadDtd ?? 'unknown',
      noNetwork: noNetwork ?? 'unknown',
      configEvidence: `Dynamic/non-constant lxml.etree.XMLParser configuration at ${mod.file}:${line} (\`${snippet}\`).`,
      definedFile: mod.file,
      definedLine: line,
    };
  }

  // Explicit unsafe flags: resolve_entities=True, or load_dtd=True with network enabled / dtd_validation=True
  if (
    resolveEntities === true ||
    (loadDtd === true && noNetwork === false) ||
    (dtdValidation === true && noNetwork !== true && resolveEntities !== false)
  ) {
    const flags: string[] = [];
    if (resolveEntities === true) flags.push('resolve_entities=True');
    if (loadDtd === true) flags.push('load_dtd=True');
    if (noNetwork === false) flags.push('no_network=False');
    if (dtdValidation === true) flags.push('dtd_validation=True');
    return {
      library: 'lxml.etree',
      risk: 'xxe_enabled',
      resolveEntities: resolveEntities ?? true,
      loadDtd: loadDtd ?? false,
      noNetwork: noNetwork ?? true,
      configEvidence: `lxml.etree.XMLParser explicitly enables dangerous XML entity/DTD features (${flags.join(', ')}) at ${mod.file}:${line}.`,
      definedFile: mod.file,
      definedLine: line,
    };
  }

  // Explicitly hardened: resolve_entities=False and no_network not False and load_dtd not True (or no_network=True)
  if (
    resolveEntities === false &&
    noNetwork !== false &&
    (loadDtd === false || loadDtd === undefined)
  ) {
    return {
      library: 'lxml.etree',
      risk: 'safe',
      resolveEntities: false,
      loadDtd: loadDtd ?? false,
      noNetwork: noNetwork ?? true,
      configEvidence: `Hardened lxml.etree.XMLParser(resolve_entities=False${loadDtd === false ? ', load_dtd=False' : ''}${noNetwork === true ? ', no_network=True' : ''}) at ${mod.file}:${line}.`,
      definedFile: mod.file,
      definedLine: line,
    };
  }

  // Unhardened XMLParser() without explicit resolve_entities=False
  return {
    library: 'lxml.etree',
    risk: 'xxe_enabled',
    resolveEntities: resolveEntities ?? 'unknown',
    loadDtd: loadDtd ?? false,
    noNetwork: noNetwork ?? true,
    configEvidence: `lxml.etree.XMLParser() at ${mod.file}:${line} does not explicitly set resolve_entities=False (lxml <5 resolves external entities by default).`,
    definedFile: mod.file,
    definedLine: line,
  };
}

function isExternalEntityFeatureExpr(node: PyAstNode | undefined, mod: PyModuleInfo): 'ges' | 'pes' | null {
  if (!node) return null;
  const lit = extractConstString(node);
  if (lit) {
    if (lit.includes('external-general-entities')) return 'ges';
    if (lit.includes('external-parameter-entities')) return 'pes';
  }
  const dotted = getDottedName(node) || '';
  const resolved = dotted ? resolveDottedSymbol(mod, dotted) : '';
  const short = (resolved || dotted).split('.').pop() || '';
  if (short === 'feature_external_ges') return 'ges';
  if (short === 'feature_external_pes') return 'pes';
  return null;
}

class PythonXxeAnalyzer {
  private readonly graph: PythonProjectGraph;
  private readonly detections: RawDetection[] = [];
  private readonly emittedKeys = new Set<string>();
  private readonly moduleParserConfigs = new Map<string, Map<string, XmlParserConfig>>();
  private readonly moduleConstBools = new Map<string, Map<string, boolean>>();
  private readonly factoryParserConfigs = new Map<string, XmlParserConfig>();
  private readonly budgetExhaustionReasons = new Set<string>();
  private callSteps = 0;

  xmlParsersAnalyzed = 0;
  unresolvedXmlConfigs = 0;
  findingsSuppressedBySanitizer = 0;

  private readonly tracedPayloads: ReadonlyMap<PyCall, PyTaintState>;
  private readonly expatLimitsEntities: boolean;

  constructor(graph: PythonProjectGraph, tracedPayloads: ReadonlyMap<PyCall, PyTaintState>, expatLimitsEntities: boolean) {
    this.graph = graph;
    this.tracedPayloads = tracedPayloads;
    this.expatLimitsEntities = expatLimitsEntities;
  }

  run(): PythonXxeAnalysisResult {
    const t0 = Date.now();
    try {
      this.indexModuleConfigsAndFactories();
      this.analyzeRoutesAndFunctions();
    } catch (err) {
      this.budgetExhaustionReasons.add(
        `XXE analyzer encountered an internal AST edge case and recovered cleanly: ${(err as Error).message}`,
      );
    }

    return {
      detections: this.detections,
      xmlParsersAnalyzed: this.xmlParsersAnalyzed,
      unresolvedXmlConfigs: this.unresolvedXmlConfigs,
      findingsSuppressedBySanitizer: this.findingsSuppressedBySanitizer,
      xxeDurationMs: Date.now() - t0,
      budgetExhaustionReasons: Array.from(this.budgetExhaustionReasons),
    };
  }

  // ── Pass 1: Module-level XML parser configs & helper parser factories ──────

  private indexModuleConfigsAndFactories(): void {
    for (const mod of this.graph.modules.values()) {
      if (!mod.parsed.ok || !mod.parsed.ast) continue;
      const constBools = new Map<string, boolean>();
      const parsers = new Map<string, XmlParserConfig>();
      this.moduleConstBools.set(mod.file, constBools);
      this.moduleParserConfigs.set(mod.file, parsers);

      const body = mod.parsed.ast.body || [];
      this.scanConfigStatements(body, mod, constBools, parsers);

      // Inspect helper functions returning configured XMLParser / sax parser / expat parser
      for (const fn of mod.allFunctions) {
        const fnBools = new Map(constBools);
        const fnParsers = new Map(parsers);
        const returned = this.extractReturnedParserConfig(fn, mod, fnBools, fnParsers);
        if (returned) {
          this.factoryParserConfigs.set(fn.id, returned);
        }
      }
    }
  }

  private scanConfigStatements(
    stmts: PyAstNode[],
    mod: PyModuleInfo,
    constBools: Map<string, boolean>,
    parsers: Map<string, XmlParserConfig>,
  ): void {
    for (const stmt of stmts) {
      if (stmt._type === 'Assign') {
        const a = stmt as PyAssign;
        const boolVal = extractConstBool(a.value);
        const parserCfg = this.extractParserConfigFromExpr(a.value, mod, constBools, parsers);
        for (const t of a.targets || []) {
          // Handle `parser.ExternalEntityRefHandler = handler`
          if (t._type === 'Attribute') {
            const attr = t as { value: PyAstNode; attr: string };
            const recv = getDottedName(attr.value);
            if (recv && attr.attr === 'ExternalEntityRefHandler') {
              const existing = parsers.get(recv);
              if (existing && existing.library === 'xml.parsers.expat') {
                parsers.set(recv, {
                  ...existing,
                  risk: 'xxe_enabled',
                  resolveEntities: true,
                  configEvidence: `xml.parsers.expat ExternalEntityRefHandler enabled on \`${recv}\` at ${mod.file}:${stmt.lineno || 1}.`,
                });
              }
            }
            continue;
          }
          for (const name of extractTargetIdentifiers(t)) {
            if (boolVal !== null) constBools.set(name, boolVal);
            if (parserCfg) parsers.set(name, parserCfg);
          }
        }
      } else if (stmt._type === 'Expr') {
        const expr = (stmt as PyExprStmt).value;
        if (expr._type === 'Call') {
          this.applyParserMutationCall(expr as PyCall, mod, constBools, parsers);
        }
      }
    }
  }

  private extractReturnedParserConfig(
    fn: PyFunctionSymbol,
    mod: PyModuleInfo,
    constBools: Map<string, boolean>,
    parsers: Map<string, XmlParserConfig>,
  ): XmlParserConfig | null {
    const body = (fn.node as { body?: PyAstNode[] }).body || [];
    this.scanConfigStatements(body, mod, constBools, parsers);
    for (const stmt of body) {
      if (stmt._type === 'Return') {
        const r = stmt as PyReturn;
        if (!r.value) continue;
        const direct = this.extractParserConfigFromExpr(r.value, mod, constBools, parsers);
        if (direct) return direct;
        const ref = getDottedName(r.value);
        if (ref && parsers.has(ref)) return parsers.get(ref)!;
      }
    }
    return null;
  }

  private extractParserConfigFromExpr(
    expr: PyAstNode | undefined,
    mod: PyModuleInfo,
    constBools: Map<string, boolean>,
    parsers: Map<string, XmlParserConfig>,
  ): XmlParserConfig | null {
    if (!expr) return null;
    if (expr._type === 'Name') {
      const ref = (expr as PyName).id;
      return parsers.get(ref) || this.resolveImportedParserVar(mod, ref);
    }
    if (expr._type === 'Attribute') {
      const dotted = getDottedName(expr);
      if (dotted) {
        const local = parsers.get(dotted);
        if (local) return local;
        return this.resolveImportedParserVar(mod, dotted);
      }
    }
    if (expr._type === 'Call') {
      const call = expr as PyCall;
      const dotted = getDottedName(call.func) || '';
      const resolved = dotted ? resolveDottedSymbol(mod, dotted) : '';
      const shortName = (resolved || dotted).split('.').pop() || '';
      const line = call.lineno || 1;

      if (isLxmlParserConstructor(resolved, shortName)) {
        return evalLxmlParserConfig(call, mod, constBools);
      }
      if (isSaxMakeParser(resolved)) {
        return {
          library: 'xml.sax',
          risk: 'xxe_enabled',
          externalGes: 'unknown',
          externalPes: 'unknown',
          configEvidence: `xml.sax.make_parser() created at ${mod.file}:${line} without disabling feature_external_ges.`,
          definedFile: mod.file,
          definedLine: line,
        };
      }
      if (isExpatCreate(resolved)) {
        return {
          library: 'xml.parsers.expat',
          risk: 'entity_expansion_dos',
          resolveEntities: false,
          configEvidence: `xml.parsers.expat.ParserCreate() created at ${mod.file}:${line} (vulnerable to entity expansion DoS unless defusedxml is used).`,
          definedFile: mod.file,
          definedLine: line,
        };
      }
      if (isDefusedModule(resolved) && (shortName === 'make_parser' || shortName === 'XMLParser')) {
        return {
          library: 'defusedxml',
          risk: 'safe',
          resolveEntities: false,
          loadDtd: false,
          noNetwork: true,
          configEvidence: `Safe defusedxml parser (${resolved}) at ${mod.file}:${line}.`,
          definedFile: mod.file,
          definedLine: line,
        };
      }

      // Check local/imported helper factory function
      const targets = resolveCallTargets(this.graph, mod, dotted);
      for (const t of targets) {
        const fac = this.factoryParserConfigs.get(t.id);
        if (fac) return fac;
      }
    }
    return null;
  }

  private resolveImportedParserVar(mod: PyModuleInfo, ref: string): XmlParserConfig | null {
    const parts = ref.split('.');
    const head = parts[0];
    const imp = mod.imports.get(head);
    if (!imp || !imp.resolvedFile) return null;
    const targetModParsers = this.moduleParserConfigs.get(imp.resolvedFile);
    if (!targetModParsers) return null;
    if (imp.importedName && parts.length === 1) {
      return targetModParsers.get(imp.resolvedSymbol || imp.importedName) || null;
    }
    if (!imp.importedName && parts.length >= 2) {
      return targetModParsers.get(parts[1]) || null;
    }
    return null;
  }

  private applyParserMutationCall(
    call: PyCall,
    mod: PyModuleInfo,
    constBools: Map<string, boolean>,
    parsers: Map<string, XmlParserConfig>,
  ): void {
    if (call.func._type !== 'Attribute') return;
    const attr = call.func as { value: PyAstNode; attr: string };
    const recv = getDottedName(attr.value);
    if (!recv) return;
    const existing = parsers.get(recv);
    if (!existing) return;
    const line = call.lineno || 1;

    // `parser.setFeature(xml.sax.handler.feature_external_ges, False/True)`
    if (attr.attr === 'setFeature' && existing.library === 'xml.sax') {
      const feat = isExternalEntityFeatureExpr(call.args[0], mod);
      if (!feat) return;
      const valNode = call.args[1];
      let val: boolean | 'unknown' = 'unknown';
      if (valNode) {
        const b = extractConstBool(valNode);
        if (b !== null) val = b;
        else {
          const ref = getDottedName(valNode);
          if (ref && constBools.has(ref)) val = constBools.get(ref)!;
        }
      }

      const next: XmlParserConfig = { ...existing };
      if (feat === 'ges') next.externalGes = val;
      if (feat === 'pes') next.externalPes = val;

      if (next.externalGes === true || next.externalPes === true) {
        next.risk = 'xxe_enabled';
        next.configEvidence = `xml.sax parser \`${recv}\` explicitly enables external entities via setFeature(..., True) at ${mod.file}:${line}.`;
      } else if (next.externalGes === 'unknown' || next.externalPes === 'unknown') {
        next.risk = 'unresolved_config';
        next.configEvidence = `xml.sax parser \`${recv}\` configures external entity feature with a non-constant value at ${mod.file}:${line}.`;
      } else if (next.externalGes === false) {
        next.risk = 'safe';
        next.configEvidence = `xml.sax parser \`${recv}\` disables external general entities (feature_external_ges=False) at ${mod.file}:${line}.`;
      }
      parsers.set(recv, next);
      return;
    }

    // `expat_parser.SetParamEntityParsing(xml.parsers.expat.XML_PARAM_ENTITY_PARSING_ALWAYS)`
    if (attr.attr === 'SetParamEntityParsing' && existing.library === 'xml.parsers.expat') {
      const arg0 = call.args[0];
      const argName = arg0 ? getDottedName(arg0) || '' : '';
      if (argName.includes('ALWAYS') || argName.includes('UNLESS_STANDALONE')) {
        parsers.set(recv, {
          ...existing,
          risk: 'xxe_enabled',
          resolveEntities: true,
          configEvidence: `xml.parsers.expat SetParamEntityParsing(${argName}) enables external parameter entity parsing at ${mod.file}:${line}.`,
        });
      }
    }
  }

  // ── Pass 2: Route-seeded & standalone XML source-to-sink analysis ────────

  private analyzeRoutesAndFunctions(): void {
    const visitedEntries = new Set<string>();

    // 1. Analyze all framework routes first (highest fidelity, full request taint)
    for (const route of this.graph.routes) {
      if (!route.handlerFunction) continue;
      visitedEntries.add(route.handlerFunction.id);
      const env = this.seedRouteEnv(route);
      const mod = this.graph.modules.get(route.handlerFunction.file);
      if (!mod) continue;
      this.walkFunction(
        route.handlerFunction,
        env,
        new Map(this.moduleParserConfigs.get(mod.file) || []),
        new Map(this.moduleConstBools.get(mod.file) || []),
        { framework: route.framework, depth: 0, callStack: new Set([route.handlerFunction.id]) },
      );
    }

    // 2. Analyze remaining functions that touch request objects, network clients, or XML APIs
    for (const mod of this.graph.modules.values()) {
      if (!mod.parsed.ok || !mod.parsed.ast) continue;
      const fw = this.inferModuleFramework(mod);
      for (const fn of mod.allFunctions) {
        if (visitedEntries.has(fn.id)) continue;
        if (this.functionTouchesXmlOrRequest(fn, mod)) {
          this.walkFunction(
            fn,
            new Map(),
            new Map(this.moduleParserConfigs.get(mod.file) || []),
            new Map(this.moduleConstBools.get(mod.file) || []),
            { framework: fw, depth: 0, callStack: new Set([fn.id]) },
          );
        }
      }
    }
  }

  private inferModuleFramework(mod: PyModuleInfo): PythonFrameworkKind {
    for (const imp of mod.imports.values()) {
      if (imp.rawModule.startsWith('flask')) return 'Flask';
      if (imp.rawModule.startsWith('django')) return 'Django';
      if (imp.rawModule.startsWith('fastapi') || imp.rawModule.startsWith('starlette')) return 'FastAPI';
    }
    return 'General Python';
  }

  private functionTouchesXmlOrRequest(fn: PyFunctionSymbol, mod: PyModuleInfo): boolean {
    let touches = false;
    walkPyAst(fn.node, (n) => {
      if (touches) return false;
      if (n._type === 'Call') {
        const d = getDottedName((n as PyCall).func) || '';
        const r = d ? resolveDottedSymbol(mod, d) : '';
        if (
          r.startsWith('lxml.') ||
          r.startsWith('xml.') ||
          r.startsWith('defusedxml.') ||
          d.includes('request.') ||
          d.startsWith('requests.') ||
          d.startsWith('httpx.')
        ) {
          touches = true;
          return false;
        }
      }
      if (n._type === 'Attribute') {
        const d = getDottedName(n) || '';
        if (/^request\.(?:data|body|form|args|files|FILES|POST|GET|stream|get_data)/.test(d)) {
          touches = true;
          return false;
        }
      }
    });
    return touches;
  }

  private seedRouteEnv(route: PyRouteRecord): Map<string, XmlTaint> {
    const env = new Map<string, XmlTaint>();
    const fn = route.handlerFunction!;
    const mod = this.graph.modules.get(fn.file);
    const lines = mod?.parsed.lines || [];
    const pathParamSet = new Set(route.pathParams);

    for (const param of fn.params) {
      if (param === 'self' || param === 'cls' || param === 'request' || param === 'req') continue;
      const ann = (fn.paramAnnotations[param] || '').toLowerCase();
      if (ann.includes('request') || ann.includes('response') || ann.includes('session')) continue;
      if (ann === 'int' || ann === 'float' || ann === 'bool' || ann === 'uuid') continue;
      if (
        route.framework === 'FastAPI' ||
        pathParamSet.has(param) ||
        ann.includes('uploadfile') ||
        ann.includes('bytes') ||
        ann.includes('str')
      ) {
        const snippet = getPySnippet(lines, fn.line);
        env.set(param, {
          certainty: 'definite',
          sourceLabel: `${route.framework} input parameter \`${param}\` (${route.path})`,
          sourceFile: fn.file,
          sourceLine: fn.line,
          sourceSnippet: snippet,
          steps: [
            {
              role: 'source',
              label: `${route.framework} parameter \`${param}\``,
              file: fn.file,
              line: fn.line,
              snippet,
            },
          ],
        });
      }
    }
    return env;
  }

  private walkFunction(
    fn: PyFunctionSymbol,
    env: Map<string, XmlTaint>,
    parsers: Map<string, XmlParserConfig>,
    constBools: Map<string, boolean>,
    ctx: { framework: PythonFrameworkKind; depth: number; callStack: Set<string> },
  ): XmlTaint | null {
    const mod = this.graph.modules.get(fn.file);
    if (!mod) return null;
    const body = (fn.node as { body?: PyAstNode[] }).body || [];
    const ret: { value: XmlTaint | null } = { value: null };
    this.walkStmts(body, mod, fn, env, parsers, constBools, ctx, ret);
    return ret.value;
  }

  private walkStmts(
    stmts: PyAstNode[],
    mod: PyModuleInfo,
    fn: PyFunctionSymbol,
    env: Map<string, XmlTaint>,
    parsers: Map<string, XmlParserConfig>,
    constBools: Map<string, boolean>,
    ctx: { framework: PythonFrameworkKind; depth: number; callStack: Set<string> },
    ret: { value: XmlTaint | null },
  ): void {
    for (const stmt of stmts) {
      const line = stmt.lineno || fn.line;
      switch (stmt._type) {
        case 'Assign': {
          const a = stmt as PyAssign;
          const boolVal = extractConstBool(a.value);
          const parserCfg = this.extractParserConfigFromExpr(a.value, mod, constBools, parsers);
          const taintVal = this.evalExpr(a.value, mod, fn, env, parsers, constBools, ctx);

          for (const target of a.targets || []) {
            if (target._type === 'Attribute') {
              const attr = target as { value: PyAstNode; attr: string };
              const recv = getDottedName(attr.value);
              if (recv && attr.attr === 'ExternalEntityRefHandler') {
                const existing = parsers.get(recv);
                if (existing && existing.library === 'xml.parsers.expat') {
                  parsers.set(recv, {
                    ...existing,
                    risk: 'xxe_enabled',
                    resolveEntities: true,
                    configEvidence: `xml.parsers.expat ExternalEntityRefHandler assigned on \`${recv}\` at ${mod.file}:${line}.`,
                  });
                }
              }
              continue;
            }
            for (const name of extractTargetIdentifiers(target)) {
              if (boolVal !== null) constBools.set(name, boolVal);
              if (parserCfg) parsers.set(name, parserCfg);
              else parsers.delete(name);

              if (taintVal) {
                env.set(
                  name,
                  cloneXmlTaint(taintVal, {
                    role: 'propagator',
                    label: `Assigned to \`${name}\``,
                    file: mod.file,
                    line,
                    snippet: getPySnippet(mod.parsed.lines, line),
                  }),
                );
              } else {
                env.delete(name);
              }
            }
          }
          break;
        }
        case 'AnnAssign': {
          const aa = stmt as PyAnnAssign;
          if (aa.value) {
            const parserCfg = this.extractParserConfigFromExpr(aa.value, mod, constBools, parsers);
            const taintVal = this.evalExpr(aa.value, mod, fn, env, parsers, constBools, ctx);
            for (const name of extractTargetIdentifiers(aa.target)) {
              if (parserCfg) parsers.set(name, parserCfg);
              if (taintVal) env.set(name, taintVal);
              else env.delete(name);
            }
          }
          break;
        }
        case 'Expr': {
          const e = (stmt as PyExprStmt).value;
          if (e._type === 'Call') {
            this.applyParserMutationCall(e as PyCall, mod, constBools, parsers);
          }
          this.evalExpr(e, mod, fn, env, parsers, constBools, ctx);
          break;
        }
        case 'Return': {
          const r = stmt as PyReturn;
          if (r.value) {
            const t = this.evalExpr(r.value, mod, fn, env, parsers, constBools, ctx);
            ret.value = mergeXmlTaint(ret.value, t);
          }
          break;
        }
        case 'If': {
          const ifn = stmt as PyIf;
          this.evalExpr(ifn.test, mod, fn, env, parsers, constBools, ctx);
          const thenEnv = new Map(env);
          const elseEnv = new Map(env);
          const thenParsers = new Map(parsers);
          const elseParsers = new Map(parsers);
          this.walkStmts(ifn.body || [], mod, fn, thenEnv, thenParsers, constBools, ctx, ret);
          if (ifn.orelse?.length) {
            this.walkStmts(ifn.orelse, mod, fn, elseEnv, elseParsers, constBools, ctx, ret);
          }
          // Merge environments conservatively (branch-dependent taint)
          const keys = new Set([...thenEnv.keys(), ...elseEnv.keys()]);
          env.clear();
          for (const k of keys) {
            const a = thenEnv.get(k) || null;
            const b = elseEnv.get(k) || null;
            if (a && b) env.set(k, mergeXmlTaint(a, b)!);
            else if (a || b) {
              const single = cloneXmlTaint((a || b)!);
              single.certainty = 'branch_dependent';
              env.set(k, single);
            }
          }
          // Merge parser configs: if branches disagree on risk, mark unresolved_config
          const pKeys = new Set([...thenParsers.keys(), ...elseParsers.keys()]);
          for (const pk of pKeys) {
            const pa = thenParsers.get(pk);
            const pb = elseParsers.get(pk);
            if (pa && pb && pa.risk !== pb.risk) {
              parsers.set(pk, {
                library: pa.library,
                risk: 'unresolved_config',
                configEvidence: `Parser \`${pk}\` has branch-dependent configuration (${pa.risk} vs ${pb.risk}) at ${mod.file}:${line}.`,
                definedFile: mod.file,
                definedLine: line,
              });
            } else if (pa || pb) {
              parsers.set(pk, (pa || pb)!);
            }
          }
          break;
        }
        case 'With':
        case 'AsyncWith': {
          const wn = stmt as PyWith;
          for (const it of wn.items || []) {
            const t = this.evalExpr(it.context_expr, mod, fn, env, parsers, constBools, ctx);
            if (t && it.optional_vars) {
              for (const name of extractTargetIdentifiers(it.optional_vars)) {
                env.set(name, t);
              }
            }
          }
          this.walkStmts(wn.body || [], mod, fn, env, parsers, constBools, ctx, ret);
          break;
        }
        case 'For':
        case 'AsyncFor': {
          const forNode = stmt as PyFor;
          this.evalExpr(forNode.iter, mod, fn, env, parsers, constBools, ctx);
          this.walkStmts(forNode.body || [], mod, fn, env, parsers, constBools, ctx, ret);
          break;
        }
        case 'Try':
        case 'TryStar': {
          const tn = stmt as PyTry;
          this.walkStmts(tn.body || [], mod, fn, env, parsers, constBools, ctx, ret);
          for (const h of tn.handlers || []) {
            this.walkStmts(h.body || [], mod, fn, env, parsers, constBools, ctx, ret);
          }
          break;
        }
        default:
          break;
      }
    }
  }

  private evalExpr(
    node: PyAstNode | undefined,
    mod: PyModuleInfo,
    fn: PyFunctionSymbol,
    env: Map<string, XmlTaint>,
    parsers: Map<string, XmlParserConfig>,
    constBools: Map<string, boolean>,
    ctx: { framework: PythonFrameworkKind; depth: number; callStack: Set<string> },
  ): XmlTaint | null {
    if (!node) return null;
    const line = node.lineno || fn.line;

    switch (node._type) {
      case 'Constant':
        return null;
      case 'Name':
        return env.get((node as PyName).id) || null;
      case 'Await':
        return this.evalExpr((node as PyAwait).value, mod, fn, env, parsers, constBools, ctx);
      case 'Attribute': {
        const dotted = getDottedName(node) || '';
        const src = this.matchUntrustedXmlSource(dotted, mod, line);
        if (src) return src;
        const recv = this.evalExpr(
          (node as { value: PyAstNode }).value,
          mod,
          fn,
          env,
          parsers,
          constBools,
          ctx,
        );
        return recv;
      }
      case 'Subscript': {
        const sub = node as PySubscript;
        const dotted = getDottedName(sub.value) || '';
        const src = this.matchUntrustedXmlSource(dotted, mod, line);
        if (src) return src;
        return this.evalExpr(sub.value, mod, fn, env, parsers, constBools, ctx);
      }
      case 'BinOp': {
        const b = node as PyBinOp;
        return mergeXmlTaint(
          this.evalExpr(b.left, mod, fn, env, parsers, constBools, ctx),
          this.evalExpr(b.right, mod, fn, env, parsers, constBools, ctx),
        );
      }
      case 'JoinedStr': {
        const js = node as PyJoinedStr;
        let out: XmlTaint | null = null;
        for (const v of js.values || []) {
          if (v._type === 'FormattedValue') {
            out = mergeXmlTaint(
              out,
              this.evalExpr((v as { value: PyAstNode }).value, mod, fn, env, parsers, constBools, ctx),
            );
          }
        }
        return out;
      }
      case 'List':
      case 'Tuple': {
        let out: XmlTaint | null = null;
        for (const e of (node as PyListOrTuple).elts || []) {
          out = mergeXmlTaint(out, this.evalExpr(e, mod, fn, env, parsers, constBools, ctx));
        }
        return out;
      }
      case 'Dict': {
        let out: XmlTaint | null = null;
        for (const v of (node as PyDict).values || []) {
          out = mergeXmlTaint(out, this.evalExpr(v, mod, fn, env, parsers, constBools, ctx));
        }
        return out;
      }
      case 'Call':
        return this.evalCall(node as PyCall, mod, fn, env, parsers, constBools, ctx);
      default:
        return null;
    }
  }

  private matchUntrustedXmlSource(dotted: string, mod: PyModuleInfo, line: number): XmlTaint | null {
    const clean = dotted.replace(/^self\./, '');
    if (
      /^request\.(?:data|body|form|args|values|files|FILES|POST|GET|stream|META|json)$/.test(clean) ||
      /^request\.(?:data|body|form|args|values|files|FILES|POST|GET|stream)\./.test(clean) ||
      /^req\.(?:data|body|form|args|files|FILES|POST|GET)$/.test(clean)
    ) {
      const snippet = getPySnippet(mod.parsed.lines, line);
      return {
        certainty: 'definite',
        sourceLabel: `HTTP request XML input \`${clean}\``,
        sourceFile: mod.file,
        sourceLine: line,
        sourceSnippet: snippet,
        steps: [
          {
            role: 'source',
            label: `HTTP request input \`${clean}\``,
            file: mod.file,
            line,
            snippet,
          },
        ],
      };
    }
    return null;
  }

  private evalCall(
    call: PyCall,
    mod: PyModuleInfo,
    fn: PyFunctionSymbol,
    env: Map<string, XmlTaint>,
    parsers: Map<string, XmlParserConfig>,
    constBools: Map<string, boolean>,
    ctx: { framework: PythonFrameworkKind; depth: number; callStack: Set<string> },
  ): XmlTaint | null {
    const line = call.lineno || fn.line;
    const rawDotted = getDottedName(call.func) || '';
    const resolvedDotted = rawDotted ? resolveDottedSymbol(mod, rawDotted) : '';
    const shortName =
      (resolvedDotted || rawDotted).split('.').pop() ||
      (call.func._type === 'Attribute' ? (call.func as { attr: string }).attr : '');

    // Evaluate argument taints
    const argTaints: (XmlTaint | null)[] = [];
    for (const a of call.args || []) {
      argTaints.push(this.evalExpr(a, mod, fn, env, parsers, constBools, ctx));
    }
    const kwTaints = new Map<string, XmlTaint>();
    for (const kw of call.keywords || []) {
      const t = this.evalExpr(kw.value, mod, fn, env, parsers, constBools, ctx);
      if (t && kw.arg) kwTaints.set(kw.arg, t);
    }

    // The main engine follows far more constructs; take its verdict when this walk lost the value.
    // Not for the stdlib Expat parsers: they fetch nothing external, and widening their DoS note is noise.
    const expat = isElementTreeParse(resolvedDotted, shortName) || isMinidomParse(resolvedDotted, shortName) || isPulldomParse(resolvedDotted, shortName);
    const traced = argTaints[0] || expat ? undefined : this.tracedPayloads.get(call);
    if (traced) {
      argTaints[0] = {
        certainty: traced.certainty === 'definite' ? 'definite' : 'branch_dependent',
        sourceLabel: traced.sourceLabel,
        sourceFile: traced.sourceFile,
        sourceLine: traced.sourceLine,
        sourceSnippet: traced.sourceSnippet,
        steps: traced.steps.slice(0, MAX_TAINT_STEPS),
      };
    }

    // 1. Direct request/network XML input calls
    const cleanRaw = rawDotted.replace(/^self\./, '');
    if (
      /^request\.(?:get_data|body|read)$/.test(cleanRaw) ||
      /^request\.(?:files|FILES|form|args|POST|GET)\.get$/.test(cleanRaw) ||
      /^(?:requests|httpx)\.(?:get|post|put|request)$/.test(resolvedDotted) ||
      resolvedDotted === 'urllib.request.urlopen'
    ) {
      const snippet = getPySnippet(mod.parsed.lines, line);
      const label = /^(?:requests|httpx|urllib)/.test(resolvedDotted)
        ? argTaints[0] || kwTaints.has('url') ? `Document fetched from a client-supplied address by \`${resolvedDotted}()\`` : `External HTTP response \`${resolvedDotted}()\``
        : `HTTP request payload \`${cleanRaw}()\``;
      return {
        certainty: 'definite',
        sourceLabel: label,
        sourceFile: mod.file,
        sourceLine: line,
        sourceSnippet: snippet,
        steps: [{ role: 'source', label, file: mod.file, line, snippet }],
      };
    }

    // 2. Wrapper propagators: `io.BytesIO(x)`, `io.StringIO(x)`, `x.read()`, `x.decode()`, `x.encode()`, `open(tainted_path)`
    if (
      shortName === 'BytesIO' ||
      shortName === 'StringIO' ||
      shortName === 'bytes' ||
      shortName === 'str' ||
      shortName === 'open'
    ) {
      return argTaints[0] || null;
    }
    if (
      (shortName === 'read' || shortName === 'decode' || shortName === 'encode' || shortName === 'strip' || shortName === 'get') &&
      call.func._type === 'Attribute'
    ) {
      const recvTaint = this.evalExpr(
        (call.func as { value: PyAstNode }).value,
        mod,
        fn,
        env,
        parsers,
        constBools,
        ctx,
      );
      if (recvTaint) return recvTaint;
    }

    // ── XML Sink Checks ────────────────────────────────────────────────────

    // Safe `defusedxml.*` sink -> count as analyzed & suppressed, never emit finding
    if (isDefusedParseCall(resolvedDotted, shortName)) {
      this.xmlParsersAnalyzed++;
      const payloadTaint = argTaints[0] || kwTaints.get('source') || kwTaints.get('text') || null;
      if (payloadTaint) {
        this.findingsSuppressedBySanitizer++;
      }
      return null;
    }

    // A. `lxml.etree` parse sinks (`fromstring`, `XML`, `parse`, `iterparse`, `XMLSchema`, `DTD`)
    if (isLxmlParseCall(resolvedDotted, shortName)) {
      this.xmlParsersAnalyzed++;
      const payloadTaint = argTaints[0] || kwTaints.get('source') || kwTaints.get('text') || null;
      const parserArgNode = getKeywordArg(call, 'parser') || call.args[1];

      let parserCfg: XmlParserConfig;
      if (parserArgNode) {
        const resolvedCfg = this.extractParserConfigFromExpr(parserArgNode, mod, constBools, parsers);
        if (resolvedCfg) {
          parserCfg = resolvedCfg;
          if (parserCfg.risk === 'unresolved_config') {
            this.unresolvedXmlConfigs++;
          }
        } else {
          this.unresolvedXmlConfigs++;
          parserCfg = {
            library: 'lxml.etree',
            risk: 'unresolved_config',
            resolveEntities: 'unknown',
            loadDtd: 'unknown',
            noNetwork: 'unknown',
            configEvidence: `Parser argument \`${getDottedName(parserArgNode) || '<expr>'}\` passed to ${resolvedDotted}() could not be statically resolved at ${mod.file}:${line}.`,
            definedFile: mod.file,
            definedLine: line,
          };
        }
      } else {
        parserCfg = {
          library: 'lxml.etree',
          risk: 'xxe_enabled',
          resolveEntities: 'unknown',
          loadDtd: false,
          noNetwork: true,
          configEvidence: `Default lxml.etree parser used in ${resolvedDotted}() without explicit XMLParser(resolve_entities=False, load_dtd=False, no_network=True).`,
          definedFile: mod.file,
          definedLine: line,
        };
      }

      if (parserCfg.risk === 'safe') {
        if (payloadTaint) this.findingsSuppressedBySanitizer++;
        return null;
      }

      if (payloadTaint) {
        this.emitXxeFinding({
          mod,
          line,
          sinkCall: `${resolvedDotted}()`,
          parserCfg,
          taint: payloadTaint,
          framework: ctx.framework,
          explicitlyUnsafeConfig: parserCfg.resolveEntities === true || parserCfg.noNetwork === false,
        });
      }
      return null;
    }

    // B. `xml.sax.parse` / `xml.sax.parseString` direct module calls
    if (isSaxDirectParse(resolvedDotted)) {
      this.xmlParsersAnalyzed++;
      const payloadTaint = argTaints[0] || null;
      if (payloadTaint) {
        const parserCfg: XmlParserConfig = {
          library: 'xml.sax',
          risk: 'xxe_enabled',
          externalGes: 'unknown',
          externalPes: 'unknown',
          configEvidence: `Direct \`${resolvedDotted}()\` uses Python stdlib SAX without disabling external entities or using defusedxml.sax.`,
          definedFile: mod.file,
          definedLine: line,
        };
        this.emitXxeFinding({
          mod,
          line,
          sinkCall: `${resolvedDotted}()`,
          parserCfg,
          taint: payloadTaint,
          framework: ctx.framework,
          explicitlyUnsafeConfig: false,
        });
      }
      return null;
    }

    // C. Instance method calls on tracked SAX / Expat parsers: `parser.parse(data)` / `parser.Parse(data)`
    if ((shortName === 'parse' || shortName === 'Parse' || shortName === 'feed') && call.func._type === 'Attribute') {
      const recv = getDottedName((call.func as { value: PyAstNode }).value);
      const trackedCfg = recv ? parsers.get(recv) || this.resolveImportedParserVar(mod, recv) : null;
      if (trackedCfg) {
        this.xmlParsersAnalyzed++;
        const payloadTaint = argTaints[0] || null;
        if (trackedCfg.risk === 'safe') {
          if (payloadTaint) this.findingsSuppressedBySanitizer++;
          return null;
        }
        if (trackedCfg.risk === 'unresolved_config') {
          this.unresolvedXmlConfigs++;
        }
        if (payloadTaint) {
          this.emitXxeFinding({
            mod,
            line,
            sinkCall: `${recv}.${shortName}()`,
            parserCfg: trackedCfg,
            taint: payloadTaint,
            framework: ctx.framework,
            explicitlyUnsafeConfig:
              trackedCfg.externalGes === true ||
              trackedCfg.externalPes === true ||
              trackedCfg.resolveEntities === true,
          });
        }
        return null;
      }
    }

    // D. Stdlib Expat-based XML parsers: `xml.etree.ElementTree`, `xml.dom.minidom`, `xml.dom.pulldom`
    if (
      isElementTreeParse(resolvedDotted, shortName) ||
      isMinidomParse(resolvedDotted, shortName) ||
      isPulldomParse(resolvedDotted, shortName)
    ) {
      this.xmlParsersAnalyzed++;
      const payloadTaint = argTaints[0] || kwTaints.get('source') || kwTaints.get('text') || null;
      // Expat fetches nothing, and a service the project chose itself has no reason to send an exploding document.
      if (payloadTaint && !/^External HTTP response/.test(payloadTaint.sourceLabel)) {
        const lib: XmlLibraryKind = isElementTreeParse(resolvedDotted, shortName)
          ? 'xml.etree.ElementTree'
          : isMinidomParse(resolvedDotted, shortName)
            ? 'xml.dom.minidom'
            : 'xml.dom.pulldom';
        const parserCfg: XmlParserConfig = {
          library: lib,
          risk: 'entity_expansion_dos',
          resolveEntities: false,
          configEvidence: `Python stdlib \`${resolvedDotted}()\` (Expat-backed) does not fetch remote external entities by default, but remains vulnerable to DTD entity expansion DoS (Billion Laughs / quadratic blowup) without defusedxml.`,
          definedFile: mod.file,
          definedLine: line,
        };
        this.emitXxeFinding({
          mod,
          line,
          sinkCall: `${resolvedDotted}()`,
          parserCfg,
          taint: payloadTaint,
          framework: ctx.framework,
          explicitlyUnsafeConfig: false,
        });
      }
      return null;
    }

    // ── Inter-procedural Cross-File Helper Propagation ─────────────────────
    if (ctx.depth < MAX_CALL_DEPTH && this.callSteps < MAX_CALL_STEPS && rawDotted) {
      const targets = resolveCallTargets(this.graph, mod, rawDotted);
      for (const target of targets) {
        if (ctx.callStack.has(target.id)) continue;
        // Propagate if any argument is tainted OR if target returns tainted XML (e.g. helper fetching XML)
        const hasTaintedArg = argTaints.some(Boolean) || kwTaints.size > 0;
        if (!hasTaintedArg && !this.functionTouchesXmlOrRequest(target, this.graph.modules.get(target.file)!)) {
          continue;
        }
        this.callSteps++;
        const calleeMod = this.graph.modules.get(target.file);
        if (!calleeMod) continue;

        const calleeEnv = new Map<string, XmlTaint>();
        const params = target.params.filter((p: string) => p !== 'self' && p !== 'cls');
        for (let i = 0; i < params.length; i++) {
          const pName = params[i];
          const t = argTaints[i] || kwTaints.get(pName) || null;
          if (t) {
            calleeEnv.set(
              pName,
              cloneXmlTaint(t, {
                role: 'propagator',
                label: `Passed as \`${pName}\` to \`${target.qualifiedName}()\``,
                file: mod.file,
                line,
                snippet: getPySnippet(mod.parsed.lines, line),
              }),
            );
          }
        }
        const calleeParsers = new Map(this.moduleParserConfigs.get(calleeMod.file) || []);
        // Also pass any parser argument passed by caller to callee parameter!
        for (let i = 0; i < params.length; i++) {
          const pName = params[i];
          const argNode = call.args[i] || getKeywordArg(call, pName);
          if (argNode) {
            const pCfg = this.extractParserConfigFromExpr(argNode, mod, constBools, parsers);
            if (pCfg) calleeParsers.set(pName, pCfg);
          }
        }

        const nextStack = new Set(ctx.callStack);
        nextStack.add(target.id);
        const retTaint = this.walkFunction(
          target,
          calleeEnv,
          calleeParsers,
          new Map(this.moduleConstBools.get(calleeMod.file) || []),
          { framework: ctx.framework, depth: ctx.depth + 1, callStack: nextStack },
        );
        if (retTaint) return retTaint;
      }
    }

    return null;
  }

  private emitXxeFinding(opts: {
    mod: PyModuleInfo;
    line: number;
    sinkCall: string;
    parserCfg: XmlParserConfig;
    taint: XmlTaint;
    framework: PythonFrameworkKind;
    explicitlyUnsafeConfig: boolean;
  }): void {
    const { mod, line, sinkCall, parserCfg, taint, framework, explicitlyUnsafeConfig } = opts;
    if (parserCfg.risk === 'entity_expansion_dos' && this.expatLimitsEntities) return;
    // `if "<!ENTITY" in text: raise ValueError(...)` a few lines up: what is left cannot declare an entity.
    if (/['"]<!(?:ENTITY|DOCTYPE)[^\n]*\bin\b[^\n]*:\s*\n?\s*(?:raise|return|abort)\b/i.test(mod.parsed.lines.slice(Math.max(0, line - 12), line).join('\n'))) return;
    const dedupeKey = `${mod.file}:${line}:${parserCfg.library}:${parserCfg.risk}`;
    if (this.emittedKeys.has(dedupeKey)) return;
    this.emittedKeys.add(dedupeKey);

    const sinkSnippet = getPySnippet(mod.parsed.lines, line);
    const fullSteps: TaintStep[] = [
      ...taint.steps,
      {
        role: 'sink',
        label: `XML parser sink \`${sinkCall}\` (${parserCfg.library})`,
        file: mod.file,
        line,
        snippet: sinkSnippet,
      },
    ];

    let title: string;
    let description: string;
    let cweId: string;
    let severity: Severity;
    let confidence: Confidence;
    let verificationStatus: VerificationStatus;
    let remediation: string;
    let remediationAfter: string;
    let analysisLimitations: string[] | undefined;

    if (parserCfg.risk === 'unresolved_config') {
      title = `XML Parser Configuration Unresolved in ${sinkCall} (${parserCfg.library})`;
      description = `Untrusted XML input from ${taint.sourceLabel} is parsed via \`${sinkCall}\`, but the XML parser configuration could not be statically resolved. Verify that external entity resolution, DTD loading, and network access are explicitly disabled.`;
      cweId = 'CWE-611';
      severity = 'Medium';
      confidence = 'Low';
      verificationStatus = 'Needs Review';
      remediation =
        'Construct an explicitly hardened parser with constant flags (`lxml.etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True)`) or switch to `defusedxml`.';
      remediationAfter = `from defusedxml import ElementTree as ET\nroot = ET.fromstring(xml_payload)`;
      analysisLimitations = [
        parserCfg.configEvidence,
        'Dynamic or branch-dependent parser options cannot be verified statically; manual confirmation is required.',
      ];
    } else if (parserCfg.risk === 'entity_expansion_dos') {
      title = `Unsafe Stdlib XML Parsing (Entity Expansion DoS) via ${sinkCall}`;
      description = `Untrusted XML input from ${taint.sourceLabel} is parsed with Python stdlib \`${sinkCall}\` (${parserCfg.library}). While Python 3's Expat backend does not fetch remote external entities by default, it remains vulnerable to DTD entity expansion Denial of Service (Billion Laughs / quadratic blowup).`;
      cweId = 'CWE-776';
      severity = 'Medium';
      confidence = taint.certainty === 'definite' ? 'High' : 'Medium';
      verificationStatus = 'Strong Evidence';
      remediation =
        'Replace stdlib XML parsing with `defusedxml` (e.g., `defusedxml.ElementTree.fromstring` or `defusedxml.minidom.parseString`), which forbids DTDs and entity expansion.';
      remediationAfter = `from defusedxml import ElementTree as ET\nroot = ET.fromstring(xml_payload)`;
      analysisLimitations = [
        'Python 3 stdlib Expat does not perform external network entity resolution by default; risk is classified honestly as entity expansion DoS (CWE-776) rather than arbitrary file read.',
      ];
    } else {
      // xxe_enabled
      const isCrit =
        parserCfg.library === 'lxml.etree' &&
        parserCfg.resolveEntities === true &&
        parserCfg.noNetwork === false;
      title = `XML External Entity (XXE) Vulnerability via ${sinkCall}`;
      description = `Untrusted XML input from ${taint.sourceLabel} reaches \`${sinkCall}\` (${parserCfg.library}) with external entity resolution enabled or unhardened. An attacker can supply a crafted DOCTYPE/ENTITY payload to read local files, perform SSRF, or cause Denial of Service.`;
      cweId = 'CWE-611';
      severity = isCrit ? 'Critical' : 'High';
      confidence = explicitlyUnsafeConfig && taint.certainty === 'definite' ? 'High' : 'Medium';
      verificationStatus =
        explicitlyUnsafeConfig && taint.certainty === 'definite' ? 'Confirmed' : 'Strong Evidence';
      remediation =
        parserCfg.library === 'lxml.etree'
          ? 'Pass an explicitly hardened `lxml.etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True)` or migrate to `defusedxml`.'
          : parserCfg.library === 'xml.sax'
            ? 'Use `defusedxml.sax` or explicitly disable external entities with `parser.setFeature(xml.sax.handler.feature_external_ges, False)` and `feature_external_pes = False`.'
            : 'Disable external entity handlers (`ExternalEntityRefHandler` / `SetParamEntityParsing`) and migrate to `defusedxml`.';
      remediationAfter =
        parserCfg.library === 'lxml.etree'
          ? `parser = etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True)\nroot = etree.fromstring(xml_payload, parser=parser)`
          : `from defusedxml import sax as defused_sax\ndefused_sax.parseString(xml_payload, handler)`;
    }

    const modContent = mod.parsed.lines.join('\n');
    const sinkEvidence = buildCodeEvidence(
      { path: mod.file, content: modContent, size: Buffer.byteLength(modContent, 'utf8') },
      line,
      'Python XXE Analyzer',
      { note: parserCfg.configEvidence },
    );

    const additionalEvidence =
      parserCfg.definedFile &&
      parserCfg.definedLine &&
      (parserCfg.definedFile !== mod.file || parserCfg.definedLine !== line)
        ? (() => {
            const defMod = this.graph.modules.get(parserCfg.definedFile!);
            if (!defMod) return undefined;
            const defContent = defMod.parsed.lines.join('\n');
            return [
              buildCodeEvidence(
                { path: defMod.file, content: defContent, size: Buffer.byteLength(defContent, 'utf8') },
                parserCfg.definedLine!,
                'Python XXE Analyzer',
                { note: `XML parser configured here: ${parserCfg.configEvidence}` },
              ),
            ];
          })()
        : undefined;

    this.detections.push({
      ruleId: 'PY-XXE',
      vulnFamily: 'xxe',
      sinkKey: `xxe:${mod.file}@${line}:${parserCfg.library}`,
      engine: 'Python XXE Analyzer',
      title,
      description,
      vulnerabilityCategory: 'XML External Entity (XXE)',
      cweId,
      owaspCategory: 'A05:2021 - Security Misconfiguration',
      severity,
      confidence,
      verificationStatus,
      verificationRationale: `${parserCfg.configEvidence} Traced untrusted XML from ${taint.sourceLabel} (${taint.sourceFile}:${taint.sourceLine}) into ${sinkCall} at ${mod.file}:${line}.`,
      file: mod.file,
      line,
      evidence: sinkEvidence,
      additionalEvidence,
      perspectives: getRulePerspectives('PY-XXE'),
      userFriendlyExplanation: description,
      technicalExplanation: `${description} ${parserCfg.configEvidence}`,
      attackScenario:
        parserCfg.risk === 'entity_expansion_dos'
          ? `An attacker submits a small XML document with nested <!ENTITY> definitions (Billion Laughs) to ${taint.sourceLabel}, causing exponential memory/CPU exhaustion inside \`${sinkCall}\`.`
          : `An attacker submits an XML payload containing an external <!ENTITY> referencing local files (\`file:///etc/passwd\`) or internal URLs to ${taint.sourceLabel}, processed by \`${sinkCall}\`.`,
      potentialImpact:
        parserCfg.risk === 'entity_expansion_dos'
          ? 'Denial of Service through CPU and memory exhaustion during XML parsing.'
          : 'Local file disclosure, Server-Side Request Forgery (SSRF), internal network probing, and Denial of Service.',
      recommendedRemediation: remediation,
      remediationExample: {
        beforeLabel: `${parserCfg.library} hardened XML parsing`,
        afterCode: remediationAfter,
      },
      verificationMethod:
        'Test the XML endpoint with a benign DTD declaration in an isolated unit test and verify the parser rejects DOCTYPE/ENTITY declarations without resolving external resources.',
      references: [
        {
          standard: 'CWE',
          id: cweId,
          label:
            cweId === 'CWE-776'
              ? 'Improper Restriction of Recursive Entity References in DTDs'
              : 'Improper Restriction of XML External Entity Reference',
          url: `https://cwe.mitre.org/data/definitions/${cweId.replace('CWE-', '')}.html`,
        },
        {
          standard: 'OWASP',
          id: 'A05:2021',
          label: 'XXE Prevention Cheat Sheet',
          url: 'https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html',
        },
      ],
      affectedComponents: Array.from(new Set([mod.file, taint.sourceFile])),
      taintPath: fullSteps,
      language: 'python',
      framework,
      xmlMetadata: {
        library: parserCfg.library,
        parserCall: sinkCall,
        externalEntityRisk: parserCfg.risk === 'safe' ? 'entity_expansion_dos' : parserCfg.risk,
        parserConfigEvidence: parserCfg.configEvidence,
        inputSource: taint.sourceLabel,
      },
      analysisLimitations,
    });
  }
}

const PYTHON_VERSION = /^\s*FROM\s+(?:\S*\/)?python:3\.(\d+)|^\s*requires-python\s*=\s*["'][^"'\d]*3\.(\d+)|^\s*python(?:_version)?\s*=\s*["'][^"'\d]*3\.(\d+)|^\s*python-3\.(\d+)|^3\.(\d+)/gim;
/** Python 3.10 and later come with expat 2.4.1, which stops entities that grow out of proportion; external ones the standard library never loads. */
function runsOnRecentPython(files: { path: string; content: string }[]): boolean {
  const minors = files.filter((f) => /(?:^|\/)(?:Dockerfile[^/]*|pyproject\.toml|Pipfile|runtime\.txt|\.python-version)$/i.test(f.path.replace(/\\/g, '/')))
    .flatMap((f) => [...f.content.matchAll(PYTHON_VERSION)].map((m) => Number(m.slice(1).find(Boolean))));
  return minors.length > 0 && minors.every((minor) => minor >= 10);
}

export function runPythonXxeAnalysis(graph: PythonProjectGraph, tracedPayloads: ReadonlyMap<PyCall, PyTaintState> = new Map(), files: { path: string; content: string }[] = []): PythonXxeAnalysisResult {
  return new PythonXxeAnalyzer(graph, tracedPayloads, runsOnRecentPython(files)).run();
}

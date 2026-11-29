# Sentinel Multi-Language Security Engine Architecture (Phase 9)

- **Scanner Version**: `1.4.0-phase9`
- **Engine Source SHA-256**: `b25c9a648f56b584d5780ca357988b4687d819a26839b6dc9743533c9a08bb4f`
- **Files Hashed**: 27
- **Architecture Mode**: Local, single-user, zero cloud dependencies

## 1. Pipeline Separation of Concerns

Sentinel's Phase 9 polyglot architecture decouples language-agnostic orchestration from language-specific parsing, module resolution, taint propagation, and authorization modeling across 13 clean stages:

1. **File Discovery & Safe Ingestion** (`shared/ingestionFilter.ts`, `server/ingestion/safeIngest.ts`): Path traversal rejection, symlink blocking, binary signature filtering, and language-aware prioritization (prioritizing backend routes, views, services, models, settings, and manifests across JS/TS and Python).
2. **Language Identification** (`server/engine/projectUnderstanding.ts`, `LanguageAdapterRegistry`): Detects repository languages and maps each source file to a registered `SecurityLanguageAdapter` without forcing Python semantics onto JS/TS AST assumptions.
3. **Language-Specific AST Parsing**:
   - JS/TS: TypeScript Compiler API AST (`server/engine/astParser.ts`).
   - Python: Isolated Python 3 stdlib `ast.parse()` bridge (`server/engine/python/pyAstBridge.py` launched with `python3 -I`, zero execution/imports, exact line/column spans, per-file syntax error isolation).
4. **Symbol Indexing**: Per-language module symbol tables (functions, async functions, classes, methods, nested closures, decorators, constants).
5. **Module Resolution**: Language-native import graph (ESM/CJS/tsconfig paths for JS/TS; absolute/relative packages, `__init__.py` re-export chains, aliases, star imports, and dynamic import tracking for Python).
6. **Framework & Route Discovery**: Framework-native routing and middleware/dependency extraction (Express/Next/Nest/Fastify for JS/TS; Flask Blueprints, Django `urls.py`/`include()`/DRF ViewSets, and FastAPI `APIRouter`/`Depends`/`Security` for Python).
7. **Source Identification**: Language/framework-specific attacker-controlled entry points (`req.query`/`req.body` vs Flask `request.args`/`request.form`/`request.json`, Django `request.GET`/`request.POST`, FastAPI typed/untyped path/query/body/header/cookie parameters).
8. **Sink Identification**: Dedicated sink registries per ecosystem (subprocess/os/SQL/NoSQL/HTTP/filesystem/deserialization/eval/SSTI/HTML/redirect/upload/config).
9. **Cross-File Taint Propagation**: Bounded interprocedural call-graph propagation with branch/guard narrowing, container tracking, and sanitizer context propagation.
10. **Sanitizer & Guard Recognition**: Context-specific sanitizers (parameterized queries, `shlex.quote`, `shell=False` fixed arg lists, `yaml.safe_load`, `ast.literal_eval`, `os.path.realpath` + prefix/boundary checks, `markupsafe.escape`, `werkzeug.utils.secure_filename`, URL allowlists).
11. **Vulnerability & Authorization Rules**: Language-specific rules emitting normalized `RawDetection` records tagged with `language` and `framework`.
12. **Finding Normalization & Deduplication** (`server/engine/layer5Correlator.ts`, `server/engine/threatMappingRegistry.ts`): Shared `Finding` contract across all languages with deterministic fingerprints, evidence snippets, taint paths, and 6-perspective threat mapping.
13. **Per-Language AnalysisCompleteness & Reporting** (`shared/types.ts`, `shared/reportBuilder.ts`): Each adapter reports an independent `LanguageCompletenessReport` covering files discovered/parsed/failed, modules resolved/unresolved, functions, routes, cross-file flows, budget exhaustions, parser failures, and stage timings.

## 2. Core Adapter Contract

Defined in `server/engine/adapters/languageAdapter.ts`:

```ts
export interface SecurityLanguageAdapter {
  readonly capabilities: LanguageAdapterCapabilities;
  detectFiles(files: IngestedFile[]): IngestedFile[];
  analyze(context: LanguageAdapterContext): Promise<LanguageAdapterRunResult>;
}
```

### Registered Adapters in Phase 9

| Adapter ID | Language | Parser | Cross-File | Frameworks |
|---|---|---|---|---|
| `jsts-adapter` | JavaScript / TypeScript | TypeScript Compiler AST (preserved byte-for-byte from Phase 8) | Yes | Express, Next.js, React, NestJS, Fastify, Koa, Hono, Vue, Svelte |
| `python-adapter` | Python (3.8–3.13) | Isolated `python3 -I` stdlib `ast.parse()` JSON bridge | Yes | Flask, Django (incl. DRF), FastAPI, General Python |

## 3. Blueprint for a Future PHP Adapter (Phase 10+ — Not Implemented in Phase 9)

Adding PHP (or Go/Java) requires **zero changes to Sentinel's core orchestrator, finding correlator, UI screens, or report exporter**:

1. Create `server/engine/php/`:
   - Safe AST parser (e.g., `php-parser` npm AST parser or isolated `php -l`/nikic AST bridge with zero execution).
   - `phpModuleGraph.ts`: PSR-4 `composer.json` autoloading, `namespace`/`use` resolution, `require`/`include` literal resolution, Laravel/Symfony controller & route discovery.
   - `phpTaintAnalyzer.ts`: `$_GET`/`$_POST`/`$_COOKIE`/`$_FILES`/`$request->input()` sources to `exec`/`shell_exec`/`system`/`unserialize`/`PDO::query`/`include`/Blade/Twig sinks.
   - `phpAuthAnalyzer.ts`: Laravel Policy/Gate/Middleware & Symfony Voter object-level authorization modeling.
   - `phpDependencyInventory.ts`: Static parsing of `composer.json` and `composer.lock`.
2. Create `server/engine/adapters/phpLanguageAdapter.ts` implementing `SecurityLanguageAdapter`.
3. Register `new PhpLanguageAdapter()` in `LanguageAdapterRegistry` inside `server/engine/scanOrchestrator.ts` and mark `.php` as `supported: 'full'` in `server/engine/projectUnderstanding.ts`.
4. Add `PHP-*` mappings to `server/engine/threatMappingRegistry.ts` and add dedicated PHP evaluation corpora (`php-synthetic-v1`, frozen blind `php-heldout-v1`, PHP official benchmarks such as DVWA).

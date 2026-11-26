# Stage B — Baseline Security Evaluation Analysis (`20261125-172755-baseline-clean`)

## Baseline Snapshot Summary (100% Unmodified Sentinel V1)

- **Baseline Run ID**: `20261125-172755-baseline-clean`
- **Random Seed**: `20260401`
- **Repositories Evaluated**: 13 real GitHub repositories at pinned commit SHAs (3 official benchmarks + 10 seeded random repos), 3,516 files analyzed, **0 crashes**, **0 timeouts**.
- **Controlled Synthetic Corpus (54 fixtures: 52 supported, 2 unsupported)**:
  - **TP=27, FP=0, TN=23, FN=2** (Unsupported excluded=2)
  - **Precision**: 100.0% (27/27) | **Recall**: 93.1% (27/29) | **F1**: 96.4% | **Specificity**: 100.0% (23/23)
- **Official Vulnerable Benchmarks (15 static supported cases, 5 excluded non-static/unsupported)**:
  - **Static Supported Recall**: **20.0% (3/15)** (TP=3, FN=12)
  - `OWASP/NodeGoat@c5cb68a708`: 3/7 detected (`NG-EVAL-01`, `NG-CSRF-01`, `NG-HEADERS-01`); 4 missed (`NG-NOSQLI-01`, `NG-REDIRECT-01`, `NG-SSRF-01`, `NG-IDOR-01`); 2 excluded (`NG-HASH-01` plaintext storage, `NG-XSS-TEMPLATE-01` Swig template config).
  - `juice-shop/juice-shop@c9f99228d9`: 0/8 detected in target files (`routes/*`, `lib/insecurity.ts`); 2 excluded (`JS-BIZ-01`, `JS-RUNTIME-01`).
  - `digininja/DVWA@502ac150ce`: 0 supported JS/TS cases; PHP lessons honestly excluded as `UNSUPPORTED` (`DVWA-PHP-01`).

---

## Prioritized Root-Cause Weaknesses (Ranked by Impact)

### 1. [CRITICAL] Alphabetical File Truncation & Minified Vendor Bundles on Large Repositories
- **Evidence**: `juice-shop/juice-shop@c9f99228d9` contains 1,498 text files. Because ingestion walked paths alphabetically up to the `maxFiles = 800` safety ceiling, all 800 slots were consumed by `data/`, `docs/`, and `frontend/` (`a..f`), completely dropping `lib/insecurity.ts` and every Express route in `routes/*` (`login.ts`, `showProductReviews.ts`, `fileServer.ts`, `profileImageUrlUpload.ts`, `redirect.ts`). This single architectural flaw caused **8 of 12 benchmark misses**.
- **Secondary Noise**: Minified vendor bundles such as `frontend/src/assets/private/dat.gui.min.js` consumed analyzable file slots and generated 11 noisy DOM XSS warnings in third-party vendor code.
- **Planned Surgical Fix**:
  - Exclude minified bundle files (`*.min.js`, `*.min.mjs`, `*.min.cjs`, `*.bundle.js`) in `shared/ingestionFilter.ts`.
  - Add deterministic security-relevance file prioritization (`computeIngestionPriority`) in `shared/ingestionFilter.ts`, `server/ingestion/safeIngest.ts`, and `evaluation/repositories/acquisitionEngine.ts` so root configs/manifests, `routes/`, `server/`, `backend/`, `api/`, `lib/`, `controllers/`, `middleware/`, `auth/`, `src/`, `app/` are always ingested before `docs/`, `test/`, `cypress/`, `i18n/`, and `data/static/`.

### 2. [CRITICAL] Missing Backend Open Redirect Sink (`res.redirect`) & Destructured Express Handler Params
- **Evidence**:
  - `server/engine/layer3SourceToSink.ts` checked `location.href`, `location.assign`, and `location.replace` in frontend mode only, omitting server-side Express `res.redirect(tainted)` (`OWASP/NodeGoat/app/routes/index.js:72` and `juice-shop/routes/redirect.ts:18`).
  - Modern TypeScript Express routes frequently destructure the `Request` parameter: `({ params, query }: Request, res: Response, next: NextFunction) => ...` (`juice-shop/routes/fileServer.ts:14` and `routes/redirect.ts:13`). Layer 3 only seeded `req.*` member expressions, not destructured Express handler parameters.
- **Planned Surgical Fix**:
  - Seed destructured Express handler parameters (`body`, `query`, `params`, `headers`, `cookies`) in `layer3SourceToSink.ts` when a function has an `ObjectPattern` first parameter paired with a `res`/`response`/`reply` second parameter.
  - Add backend `res.redirect(tainted)` (and 2-arg `res.redirect(statusCode, tainted)`) sink emitting `TAINT-OPEN-REDIRECT`.

### 3. [HIGH] Incomplete SSRF HTTP Client Sink Coverage (`needle`, `superagent`, `request`, `got()`)
- **Evidence**: `OWASP/NodeGoat/app/routes/research.js:12` invokes `needle.get(url, ...)` with `req.query.url + req.query.symbol`. `layer3SourceToSink.ts:1328` only matched `axios|http|https|got|undici` and `fetch`/`axios`.
- **Planned Surgical Fix**: Extend SSRF sink matching in `layer3SourceToSink.ts` to cover `needle`, `superagent`, `request`, `got`, `ky`, and `node-fetch`.

### 4. [HIGH] Missing Server-Side Reflected XSS Sink (`res.send` / `res.write` with HTML Markup)
- **Evidence**: Synthetic fixture `FE-XSS-04-REFLECTED-SERVER-UNSUPPORTED` (`res.send(\`<h1>Results for \${req.query.q}</h1>\`)`) produced 0 detections (1 of only 2 synthetic FNs).
- **Planned Surgical Fix**: Add `TAINT-REFLECTED-XSS` sink in `layer3SourceToSink.ts` (mapped in `threatMappingRegistry.ts`) on `res.send`/`res.write`/`res.end` strictly when unsanitized tainted input is concatenated/interpolated with HTML tags (`<[a-zA-Z]`) or inside a `text/html` response, preventing JSON/plain-text false positives.

### 5. [HIGH] Missing `jws.decode()` JWT Detection & Unprojected `User.find()` Excessive Data Exposure
- **Evidence**:
  - `juice-shop/lib/insecurity.ts:56` calls `jws.decode(token)` (JWS library sibling of `jsonwebtoken`), while `layer2AstAnalyzer.ts:770` matched only `/jwt/i`.
  - Synthetic fixture `BIZ-DATA-01-VULN` (`const users = await User.find(); res.json(users);`) produced 0 detections (the 2nd of 2 synthetic FNs) because `BE-EXCESSIVE-USER-DATA` only matched raw SQL `SELECT * FROM users`.
- **Planned Surgical Fix**:
  - Match `jws.decode(...)` alongside `jwt.decode(...)` in `BE-JWT-DECODE-UNVERIFIED`.
  - Detect unprojected `User.find()` / `UserModel.find()` without `.select(...)` or projection second argument in `BE-EXCESSIVE-USER-DATA` when in a route handler returning JSON.

### 6. [HIGH] Verified False Positives: Markdown Documentation DB URIs & Sequelize SQL ORM Misclassified as NoSQL Injection
- **Evidence**:
  - `OWASP/NodeGoat/README.md:61,135` triggered Critical `SEC-DB-CONN` on example documentation URIs.
  - `juice-shop` Sequelize calls (`UserModel.findOne({ where: { ... } })`) were misclassified as `TAINT-NOSQL-INJECTION` because `hasMongoContext` matched `Model`.
- **Planned Surgical Fix**:
  - Exclude `.md`/`.txt` documentation files from generic `SEC-DB-CONN` and `SEC-JWT-LITERAL` example-string matches in `layer1ConfigSecrets.ts` (while still flagging real cloud keys/PEM keys if committed).
  - Guard `NOSQL_SINKS` in `layer2AstAnalyzer.ts` and `layer3SourceToSink.ts` so Sequelize/TypeORM/Prisma `{ where: ... }` calls without Mongo `$` operators are never misclassified as NoSQL injection.

---

## Known V1 Architectural Boundaries (Preserved Honestly)
- Cross-file constructor/DAO callback taint (`app/routes/session.js` → `new UserDAO(db)` → `app/data/user-dao.js` `usersCol.findOne({ userName })`) and cross-file Express route registration (`app.get('/allocations/:userId', isLoggedIn, allocationsHandler.displayAllocations)` in `index.js` calling `allocations.js`) require full cross-file call-graph / class-instance resolution beyond V1 bounded inter-procedural scope.
- Non-JS/TS languages (PHP in DVWA, Python in PyViCare, Java in WebGoat/BenchmarkJava, Go/Java/Python microservices in crAPI) remain explicitly unsupported for AST/taint analysis.

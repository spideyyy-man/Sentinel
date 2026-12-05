# Core V5 — Local folder monitoring (initial stage)

Run only against a folder you own or are authorized to inspect. Use a dedicated source folder, not a drive root or a live system directory. The monitor does not execute the files or modify the monitored project.

With Node 22.23.4, from the Sentinel repository:

```powershell
node scripts/folder-monitor.mjs capture "D:\MyProject"
```

Save the JSON output as UTF-8 in a private file outside the monitored directory. PowerShell users can use `Out-File -Encoding utf8` with PowerShell 7; Windows PowerShell 5.1 adds a BOM, so use a UTF-8 editor or a BOM-free output method.

```powershell
node scripts/folder-monitor.mjs check "D:\MyProject" "D:\PrivateReceipts\baseline.json"
node scripts/folder-monitor.mjs watch "D:\MyProject" "D:\PrivateReceipts\baseline.json"
```

The watch command checks every 30 seconds after each observation completes, until interrupted or reassessment becomes necessary. It does not run as a service.

- Exit 0: observed scope unchanged at check time, not verified secure.
- Exit 2: changed content, changed dependency declarations, expired baseline (24 hours), unavailable evidence, or observation error. Reassess manually before relying on older scan results.
- Exit 1: invalid CLI usage.

Scope: regular files under the selected folder, excluding directories named .git, node_modules and dist (case-insensitive). File and entry counts, total bytes, per-file size and depth are bounded. Unsupported or inaccessible entries stop the observation instead of silently passing. A dependency digest covers recognized manifest/lockfile names, not installed packages or new advisory disclosures. Hashes and counts are local evidence; they may still reveal information and should be kept private. Folder reads are not an atomic snapshot; transient changes between polls can be missed. Do not interpret unchanged as verified, safe, or unchanged deployment state.

A capture is a monitoring baseline, not a Sentinel scan identity or certificate. For this initial stage, perform a fresh authorized scan and capture a new baseline after reviewing drift. Automatic scan scheduling, durable monitoring records, scan identity binding, UI integration, advisory refresh and production acceptance remain follow-up work. Never renew a baseline alone as a substitute for reassessment.

## Persistent history and reassessment requests

Use a dedicated private SQLite file in an existing directory outside the monitored project. Do not point this command at Sentinel's main database or an unrelated database. The history mode is opt-in:

```powershell
node scripts/monitor-history.mjs tick "D:\MyProject" "D:\PrivateReceipts\baseline.json" "D:\PrivateReceipts\monitor.sqlite"
node scripts/monitor-history.mjs watch "D:\MyProject" "D:\PrivateReceipts\baseline.json" "D:\PrivateReceipts\monitor.sqlite"
node scripts/monitor-history.mjs status "D:\PrivateReceipts\monitor.sqlite"
```

Each completed observation is recorded transactionally. Changed, expired or unavailable observations create or update one pending reassessment request per observed folder identifier. History survives process restart; a matching observation or new baseline does not clear a pending request. The command never launches a scan and stops when reassessment is required. A human must review the request and initiate a new assessment. Automatic resolution, scan binding, dashboard history integration and a service scheduler remain pending. The store retains up to 10,000 events, then stops rather than silently removing evidence. Archive it privately before beginning a new history database. History is unsigned and contains aggregate identifiers; it is not proof of security or a tamper-proof audit trail.

## Compare a completed scan with a local folder observation

For newly completed folder scans with no skipped input and losslessly represented text, the assurance export includes an optional aggregate monitor-compatible content identity. Use the downloaded assurance JSON outside the monitored folder:

```powershell
node scripts/folder-monitor.mjs match-scan "D:\MyProject" "D:\PrivateReceipts\assurance.json"
```

Matching scoped content returns exit 0; changed, expired, or unavailable evidence returns exit 2. Legacy scans, skipped input and incomplete scans are ineligible. A match is only equality of the recorded relative paths and UTF-8 bytes with the observed file set. Generated directory exclusions still apply. This export is unsigned; it does not bind a canonical local path to an authenticated scan, resolve a pending request, certify security or establish that deployment or dependencies are safe. Do not use it as an automatic queue-clearing mechanism.

## Controlled offline reassessment runner

After a monitoring event has created a pending request, explicitly initiate a static reassessment of the authorized folder:

```powershell
node scripts/reassess-runner.mjs run "D:\MyProject" "D:\PrivateReceipts\monitor.sqlite"
node scripts/reassess-runner.mjs status "D:\MyProject" "D:\PrivateReceipts\monitor.sqlite"
```

Requires the pinned Node runtime and installed repository dependencies. The runner matches the canonical folder identifier against a pending request, launches only the fixed Sentinel worker, uses offline mode with optional native scanners disabled, and collects only bounded eligible input. It does not run project code or install packages. The worker compares observations before and after analysis; transient changes can still be missed. It stores aggregate scan evidence in the dedicated history database, not the primary scan repository. One running attempt per history database, three attempts per event, 120-second wall timeout with a short termination grace period, and a 768 MB Node heap setting are initial limits. The heap setting is not an OS-wide memory cap. Cancellation and worker failures retain attempt status; a hard crash can leave a running claim requiring manual administrative recovery rather than automatically risking a duplicate scan. No unattended service, automatic queue resolution, or approval is enabled. The output is local unsigned evidence and may be partial. The scanner's coverage limitations and generated directory exclusions still apply.

## Command Center monitoring dashboard

Export a read-only aggregate monitoring snapshot using the dedicated history database:

```powershell
node scripts/monitor-dashboard.mjs "D:\PrivateReceipts\monitor.sqlite"
```

Save the JSON output privately as UTF-8, then select it in Sentinel Command Center → Monitoring & reassessment. The panel shows observation counts, pending requests, attempt counts, and up to 20 recent entries in each category. Older histories without an attempts table report unknown attempt counts. The export excludes paths, full root identifiers, scan evidence and source snippets. Shortened identifiers are display labels, not identity proof. The file is parsed locally in the browser; it is not uploaded or automatically saved. It is an unsigned historical snapshot, not live status. Refresh by exporting and importing a new snapshot. Importing never executes a scan or resolves a queue request.

## Advisory refresh

For an authorized project, export its Sentinel CycloneDX dependency inventory. Review it first: online refresh sends eligible package names, ecosystems and exact versions to OSV.dev. Private package metadata may be sensitive. No source files are sent. Refresh requires explicit online consent and refuses to run when Sentinel offline mode is enabled.

```powershell
node scripts/advisory-refresh.mjs refresh "D:\PrivateReceipts\project.cdx.json" --online
node scripts/advisory-refresh.mjs compare "D:\PrivateReceipts\previous-advisories.json" "D:\PrivateReceipts\current-advisories.json"
```

Save refresh output in private UTF-8 files. The comparison accepts matching exact-version query sets only and flags newly observed matches, changed matches, differing inventories or unavailable/stale observations. A newly observed match is not necessarily a newly disclosed vulnerability. The lookup is bounded to 200 exact versions, batches of 50, 15 seconds per batch and 1 MiB response per batch; incomplete or paginated responses fail rather than silently claiming success. Unsupported and unresolved entries are not queried. This is unsigned manifest-based evidence, not a verified installed dependency graph or security certificate. No background scheduler, dashboard notification wiring or automatic queue mutation is enabled. Re-run explicitly on a suitable cadence.

### Advisory comparison in Command Center

Under Monitoring & reassessment, import the previous and current advisory observation JSON files. The comparison uses the same validation and age policy as the CLI, and automatically reevaluates age every 30 seconds while open. It displays aggregate query coverage, existing match count, newly observed and no-longer-observed matches, and a reassessment recommendation. Inputs are limited to 2 MiB each; malformed or duplicate match records are rejected. Importing does not query OSV, persist the files, trigger a scan, or resolve a queued request. Refresh the observations externally using explicit consent. A no-new-matches result is not a clean bill of health.

## Core V5 release acceptance

Run `npm run test:monitor-acceptance` with installed locked dependencies and the pinned Node toolchain. The suite exercises the real CLI sequence on a temporary synthetic project, including baseline capture, change detection, durable queue creation, offline reassessment, aggregate dashboard export and duplicate prevention. It also tests a wrong-folder baseline, unsupported file input, history capacity and worker timeout. A 258-file synthetic observation reports measured latency in the test log; this is not a production-scale benchmark or a latency guarantee.

Release acceptance requires passing the Windows and Linux regression suites, successful builds and repeat-build integrity checks. Full production acceptance additionally requires an authorized real-project pilot, recovery and operational review, and independent security assessment. The command center uses imported historical snapshots; unattended scheduling, live notifications and authenticated queue resolution remain outside this release. A stuck running attempt is not automatically cleared. Review locally before sharing any monitoring or advisory evidence.

## Core V6: streaming memory optimization

The observer now reuses one 64 KiB scratch buffer per sequential traversal instead of allocating a new buffer for each file. Optional analysis input collection uses an independent, exact-size buffer per admitted file rather than a chunk array followed by concatenation. The file contents, ordering, aggregate hash format, byte limits, cancellation and pre/post-read metadata checks remain unchanged. Separate observations have independent buffers. This is an allocation reduction, not a measured wall-clock speedup or a reduction in total process RSS. The V5 acceptance suite's synthetic benchmark remains a useful comparison point; runner load and filesystem differences affect timings. No metadata-only caching or skipped hashing is introduced.

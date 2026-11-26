# Sentinel Evaluation Lab — Limitations & Methodological Boundaries

- **Run ID**: `20261125-175123-after-improvements`
- **Profile**: `regression`
- **Random Seed**: `20260401`
- **Generated At**: 2026-11-25T17:51:38.597Z

## 1. Execution & Safety Boundaries
- **Static Analysis Only**: Sentinel never executes downloaded repositories, `npm install`, lifecycle hooks, build scripts, or repository test suites.
- **Dynamic Analysis Status**: Not executed — Dynamic analysis skipped: no disposable container runtime (Docker) is installed in this environment. Per safety policy, untrusted or benchmark apps are never executed directly on the host OS.

## 2. Independent External Tool Availability
- **Semgrep** (`semgrep`): **UNAVAILABLE** — Install: `pip install semgrep (or run via WSL2 on Windows)` (Semgrep recommends WSL2 on Windows for full rule-engine support.)
- **Gitleaks** (`gitleaks`): **UNAVAILABLE** — Install: `winget install Gitleaks.Gitleaks  (or choco install gitleaks)` (Native Windows single binary available via winget/GitHub Releases.)
- **OSV-Scanner** (`osv-scanner`): **UNAVAILABLE** — Install: `go install github.com/google/osv-scanner/cmd/osv-scanner@latest  (or GitHub Releases .exe)` (Native Windows binary available on GitHub Releases.)
- **Trivy** (`trivy`): **UNAVAILABLE** — Install: `winget install AquaSecurity.Trivy  (or scoop install trivy)` (Native Windows binary available via winget/scoop.)
- **CodeQL CLI** (`codeql`): **UNAVAILABLE** — Install: `Download CodeQL bundle from https://github.com/github/codeql-action/releases` (Native Windows zip bundle available; requires adding codeql/ to PATH.)
- **OWASP ZAP** (`owasp-zap`): **UNAVAILABLE** — Install: `winget install OWASP.ZAP  (or isolated container)` (Only permitted against explicitly approved local benchmark containers with strict network/host isolation.)

## 3. Ground-Truth Methodology Honesty
- **Synthetic Corpus**: Controlled positive/negative fixtures have verified ground truth; Precision, Recall, F1, Specificity, FPR, and FNR are calculated strictly on **supported** fixtures, with unsupported categories (e.g., LDAP injection, SSTI) excluded and reported separately.
- **Official Benchmarks**: Ground-truth items are explicitly classified into `static_detectable`, `runtime_only`, `config_deployment`, `business_logic`, and `unsupported` (e.g., Java/PHP/Go/Python). Unsupported and non-statically-evaluable items are **never** counted as Sentinel false negatives.
- **Randomly Sampled Real-World GitHub Repositories**: Treated strictly as an **unverified discovery dataset**. Findings are reported as **candidates requiring human review**; no false-positive or false-negative percentages are fabricated for unverified repositories.

## 4. Run-Specific Limitations Observed
- Sentinel V1 static AST and inter-procedural taint analysis supports JavaScript/TypeScript/Node.js/React/Express only; Python, Java, PHP, Go, and template languages (Swig/Pug/Angular HTML) are unsupported or partial.
- External security tools unavailable in this environment: Semgrep, Gitleaks, OSV-Scanner, Trivy, CodeQL CLI, OWASP ZAP.
- Dynamic analysis skipped: no disposable container runtime (Docker) is installed in this environment. Per safety policy, untrusted or benchmark apps are never executed directly on the host OS.
- Evaluation ran with deterministic offline advisory matching (enableLiveOsv=false) to guarantee repeatable offline results without flaky external API variance; pass --live-osv to query live OSV.dev.
- Repository juice-shop/juice-shop hit Sentinel's 800 analyzable-files safety ceiling (1498 total files seen).
- Repository 732124645/qiwu-vue-admin hit Sentinel's 800 analyzable-files safety ceiling (2523 total files seen).

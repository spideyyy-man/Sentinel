import fs from 'fs';
import path from 'path';
import { DEFAULT_EVAL_CONFIG } from './config/evalConfig';
import { runEvaluationLab } from './runners/evalRunner';
import { compareEvaluationRuns } from './runners/metricsEngine';
import { writeRegressionReport } from './runners/reportGenerator';
import type { EvalProfile, EvaluationRunReport } from './types';

function printHelp(): void {
  console.log(`
Sentinel Security Evaluation Lab CLI

Usage:
  sentinel eval --profile <quick|full|fixtures|benchmarks|random|regression> [options]
  sentinel eval --repository <owner>/<repo> [options]
  sentinel eval --category <category> [options]
  sentinel eval --compare <baseline-run-id> <candidate-run-id>
  sentinel eval --report latest
  sentinel review <folder> --help    Review a local folder for new findings
  sentinel connect                   Sign in to the Claude Console in your browser, for review --ai

Options:
  --profile <name>      Evaluation profile (default: quick)
  --repository <slug>   Evaluate a single GitHub repository (<owner>/<repo>)
  --category <name>     Run synthetic fixtures matching a vulnerability category
  --seed <int>          Reproducible random seed (default: ${DEFAULT_EVAL_CONFIG.defaultRandomSeed})
  --label <name>        Custom run label appended to run-id folder
  --live-osv            Query live OSV.dev API (default: deterministic offline advisories)
  --compare <a> <b>     Compare two completed evaluation runs and emit regression-report.md
  --report <id|latest>  Display summary.md of the specified or latest evaluation run
  --help                Show this help
`.trim());
}

function loadRunReport(runIdOrLatest: string): { runId: string; dir: string; report: EvaluationRunReport } {
  const resultsDir = DEFAULT_EVAL_CONFIG.resultsDir;
  let runId = runIdOrLatest.trim();
  if (runId === 'latest') {
    const ptr = path.join(resultsDir, 'LATEST_RUN.txt');
    if (fs.existsSync(ptr)) {
      runId = fs.readFileSync(ptr, 'utf8').trim();
    } else if (fs.existsSync(resultsDir)) {
      const dirs = fs
        .readdirSync(resultsDir, { withFileTypes: true })
        .filter((d) => d.isDirectory())
        .map((d) => d.name)
        .sort();
      runId = dirs[dirs.length - 1] || '';
    }
  }
  if (!runId) {
    throw new Error('No evaluation runs found in evaluation/results/. Run `sentinel eval --profile quick` first.');
  }
  const dir = path.join(resultsDir, runId);
  const jsonPath = path.join(dir, 'results.json');
  if (!fs.existsSync(jsonPath)) {
    throw new Error(`Evaluation run results not found at ${jsonPath}`);
  }
  const report = JSON.parse(fs.readFileSync(jsonPath, 'utf8')) as EvaluationRunReport;
  return { runId, dir, report };
}

async function main(): Promise<void> {
  let args = process.argv.slice(2);
  // Allow both `sentinel eval --profile quick` and `tsx evaluation/cli.ts --profile quick`
  if (args[0] === 'eval') {
    args = args.slice(1);
  }

  if (args.includes('--help') || args.includes('-h')) {
    printHelp();
    return;
  }

  const getArg = (flag: string): string | undefined => {
    const idx = args.indexOf(flag);
    if (idx >= 0 && idx + 1 < args.length) return args[idx + 1];
    const eq = args.find((a) => a.startsWith(`${flag}=`));
    if (eq) return eq.slice(flag.length + 1);
    return undefined;
  };

  // --report <latest|run-id>
  const reportArg = getArg('--report');
  if (reportArg) {
    const { dir } = loadRunReport(reportArg);
    const summaryPath = path.join(dir, 'summary.md');
    if (!fs.existsSync(summaryPath)) {
      throw new Error(`Summary report not found at ${summaryPath}`);
    }
    console.log(fs.readFileSync(summaryPath, 'utf8'));
    return;
  }

  // --compare <baseline-run-id> <candidate-run-id>
  const compareIdx = args.indexOf('--compare');
  if (compareIdx >= 0) {
    const baseId = args[compareIdx + 1];
    const candId = args[compareIdx + 2];
    if (!baseId || !candId) {
      throw new Error('Usage: sentinel eval --compare <baseline-run-id> <candidate-run-id>');
    }
    const base = loadRunReport(baseId);
    const cand = loadRunReport(candId);
    const diff = compareEvaluationRuns(base.report, cand.report);
    const { mdPath, jsonPath } = writeRegressionReport(cand.dir, diff);
    console.log(fs.readFileSync(mdPath, 'utf8'));
    console.log(`Saved regression diff to:\n  - ${mdPath}\n  - ${jsonPath}`);
    return;
  }

  const profileRaw = (getArg('--profile') || 'quick') as EvalProfile;
  const validProfiles: EvalProfile[] = [
    'quick',
    'full',
    'fixtures',
    'benchmarks',
    'random',
    'regression',
  ];
  if (!validProfiles.includes(profileRaw)) {
    throw new Error(`Unsupported profile "${profileRaw}". Valid profiles: ${validProfiles.join(', ')}`);
  }

  const repository = getArg('--repository');
  const category = getArg('--category');
  const label = getArg('--label');
  const seedRaw = getArg('--seed');
  const seed = seedRaw ? Number.parseInt(seedRaw, 10) : DEFAULT_EVAL_CONFIG.defaultRandomSeed;
  if (!Number.isFinite(seed)) {
    throw new Error(`Invalid --seed value "${seedRaw}". Expected integer.`);
  }
  const enableLiveOsv = args.includes('--live-osv');

  const abortController = new AbortController();
  const onSignal = () => {
    console.error('\n[eval] Signal received — cancelling remaining work and saving completed results...');
    abortController.abort();
  };
  process.on('SIGINT', onSignal);
  process.on('SIGTERM', onSignal);

  try {
    const { report, outputDir } = await runEvaluationLab({
      profile: profileRaw,
      label,
      seed,
      repository,
      category,
      enableLiveOsv,
      abortSignal: abortController.signal,
    });

    console.log('\n================ EVALUATION COMPLETE ================');
    console.log(`Run ID:     ${report.runId}`);
    console.log(`Output Dir: ${outputDir}`);
    if (report.syntheticMetrics.totalFixtures > 0) {
      const m = report.syntheticMetrics.overallSupported;
      console.log(
        `Synthetic:  TP=${m.tp} FP=${m.fp} TN=${m.tn} FN=${m.fn} (Unsupported=${m.unsupportedExcluded}) | P=${m.precisionDisplay} R=${m.recallDisplay} F1=${m.f1Display}`,
      );
    }
    if (report.benchmarkMetrics.totalCases > 0) {
      const b = report.benchmarkMetrics.overallSupportedStatic;
      console.log(
        `Benchmarks: Static Supported Recall=${b.recallDisplay} (TP=${b.tp}, FN=${b.fn}, Excluded=${b.unsupportedExcluded})`,
      );
    }
    console.log(
      `Repos:      ${report.operationalStats.totalReposCompleted}/${report.operationalStats.totalReposAttempted} completed, ${report.operationalStats.totalFilesAnalyzed} files analyzed`,
    );
    console.log('=====================================================\n');
  } finally {
    process.off('SIGINT', onSignal);
    process.off('SIGTERM', onSignal);
  }
}

main().catch((err) => {
  console.error(`[sentinel eval] ERROR: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});

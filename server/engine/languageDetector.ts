import { performance } from 'node:perf_hooks';
import type {
  IngestedFile,
  LanguageSelectionMode,
  LanguageSelectionSummary,
} from '../../shared/types';

export type SupportedLanguageId = 'javascript_typescript' | 'python';

const JS_TS_SOURCE_EXTENSIONS = new Set([
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.ts',
  '.tsx',
  '.mts',
  '.cts',
  // Server templates of a Node project; checked by the Layer 2 EJS rule.
  '.ejs',
]);

const JS_TS_MANIFEST_BASENAMES = new Set([
  'package.json',
  'tsconfig.json',
  'jsconfig.json',
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lockb',
]);

const PYTHON_MANIFEST_BASENAMES = new Set([
  'pyproject.toml',
  'requirements.txt',
  'poetry.lock',
  'pipfile',
  'pipfile.lock',
  'setup.py',
  'setup.cfg',
  'uv.lock',
]);

const UNSUPPORTED_EXTENSION_LANGUAGE: Record<string, string> = {
  '.php': 'PHP',
  '.go': 'Go',
  '.java': 'Java',
  '.rb': 'Ruby',
  '.rs': 'Rust',
  '.cs': 'C#',
  '.kt': 'Kotlin',
  '.kts': 'Kotlin',
  '.swift': 'Swift',
  '.c': 'C/C++',
  '.cpp': 'C/C++',
  '.cc': 'C/C++',
  '.h': 'C/C++',
  '.hpp': 'C/C++',
};

export interface LanguageDetectionPlan {
  selectedMode: LanguageSelectionMode;
  detectedLanguages: LanguageSelectionSummary['detectedLanguages'];
  isMixedProject: boolean;
  confidence: 'high' | 'medium' | 'low';
  confidenceReason: string;
  activateJsTs: boolean;
  activatePython: boolean;
  jsTsFiles: IngestedFile[];
  pythonFiles: IngestedFile[];
  activeAdapters: string[];
  skippedAdapters: string[];
  filesAssignedByAdapter: Record<string, number>;
  excludedByLanguageSelection: LanguageSelectionSummary['excludedByLanguageSelection'];
  unsupportedFiles: LanguageSelectionSummary['unsupportedFiles'];
  detectionDurationMs: number;
}

function getExtension(filePath: string): string {
  const base = filePath.split('/').pop()?.toLowerCase() || '';
  const dot = base.lastIndexOf('.');
  return dot > 0 ? base.slice(dot) : '';
}

function getBasename(filePath: string): string {
  return filePath.split('/').pop()?.toLowerCase() || '';
}

function isPythonManifest(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  const base = getBasename(lower);
  if (PYTHON_MANIFEST_BASENAMES.has(base)) return true;
  if (/^requirements[-_.a-z0-9]*\.txt$/.test(base)) return true;
  if (lower.includes('/requirements/') && base.endsWith('.txt')) return true;
  return false;
}

function computeLanguageConfidence(sourceCount: number, manifestCount: number): 'high' | 'medium' | 'low' {
  if (sourceCount > 0 && manifestCount > 0) return 'high';
  if (sourceCount >= 2) return 'high';
  if (sourceCount === 1 || manifestCount > 0) return 'medium';
  return 'low';
}

export function detectProjectLanguagesAndPlan(
  files: IngestedFile[],
  selectedMode: LanguageSelectionMode = 'auto',
): LanguageDetectionPlan {
  const t0 = performance.now();

  const jsTsFiles: IngestedFile[] = [];
  const pythonFiles: IngestedFile[] = [];
  const jsManifests: string[] = [];
  const pythonManifests: string[] = [];
  const unsupportedCounts = new Map<string, number>();

  for (const file of files) {
    const ext = getExtension(file.path);
    const base = getBasename(file.path);

    if (JS_TS_SOURCE_EXTENSIONS.has(ext)) {
      jsTsFiles.push(file);
    } else if (ext === '.py') {
      pythonFiles.push(file);
    } else if (ext && UNSUPPORTED_EXTENSION_LANGUAGE[ext]) {
      const lang = UNSUPPORTED_EXTENSION_LANGUAGE[ext];
      unsupportedCounts.set(lang, (unsupportedCounts.get(lang) || 0) + 1);
    }

    if (JS_TS_MANIFEST_BASENAMES.has(base)) {
      jsManifests.push(file.path);
    }
    if (isPythonManifest(file.path)) {
      pythonManifests.push(file.path);
    }
  }

  const detectedLanguages: LanguageSelectionSummary['detectedLanguages'] = [];
  if (jsTsFiles.length > 0 || jsManifests.length > 0) {
    detectedLanguages.push({
      id: 'javascript_typescript',
      label: 'JavaScript / TypeScript',
      sourceFiles: jsTsFiles.length,
      manifestFiles: jsManifests.slice(0, 8),
      confidence: computeLanguageConfidence(jsTsFiles.length, jsManifests.length),
    });
  }
  if (pythonFiles.length > 0 || pythonManifests.length > 0) {
    detectedLanguages.push({
      id: 'python',
      label: 'Python',
      sourceFiles: pythonFiles.length,
      manifestFiles: pythonManifests.slice(0, 8),
      confidence: computeLanguageConfidence(pythonFiles.length, pythonManifests.length),
    });
  }

  const hasJsSource = jsTsFiles.length > 0;
  const hasPySource = pythonFiles.length > 0;
  const hasJsSignal = hasJsSource || jsManifests.length > 0;
  const hasPySignal = hasPySource || pythonManifests.length > 0;
  const isMixedProject = hasJsSource && hasPySource;

  const unsupportedLanguages = Array.from(unsupportedCounts.entries())
    .map(([name, fileCount]) => ({ name, fileCount }))
    .sort((a, b) => b.fileCount - a.fileCount || a.name.localeCompare(b.name));
  const totalUnsupportedFiles = unsupportedLanguages.reduce((sum, l) => sum + l.fileCount, 0);

  let activateJsTs = false;
  let activatePython = false;
  const excludedLanguages: { name: string; fileCount: number }[] = [];
  let excludedNote = 'No supported source files were excluded by language selection.';

  if (selectedMode === 'auto') {
    activateJsTs = hasJsSource;
    activatePython = hasPySource || pythonManifests.length > 0;
  } else if (selectedMode === 'javascript_typescript') {
    activateJsTs = hasJsSource;
    activatePython = false;
    if (pythonFiles.length > 0) {
      excludedLanguages.push({ name: 'Python', fileCount: pythonFiles.length });
      excludedNote = `${pythonFiles.length} Python source file(s) were detected but excluded because scan scope was explicitly limited to JavaScript / TypeScript. Excluded files were not analyzed and must not be assumed clean or secure.`;
    }
  } else if (selectedMode === 'python') {
    activateJsTs = false;
    activatePython = hasPySource || pythonManifests.length > 0;
    if (jsTsFiles.length > 0) {
      excludedLanguages.push({ name: 'JavaScript / TypeScript', fileCount: jsTsFiles.length });
      excludedNote = `${jsTsFiles.length} JavaScript / TypeScript source file(s) were detected but excluded because scan scope was explicitly limited to Python. Excluded files were not analyzed and must not be assumed clean or secure.`;
    }
  }

  const activeAdapters: string[] = [];
  const skippedAdapters: string[] = [];
  const filesAssignedByAdapter: Record<string, number> = {};

  if (activateJsTs) {
    activeAdapters.push('js-ts-adapter');
    filesAssignedByAdapter['js-ts-adapter'] = jsTsFiles.length;
  } else {
    skippedAdapters.push('js-ts-adapter');
    filesAssignedByAdapter['js-ts-adapter'] = 0;
  }

  if (activatePython) {
    activeAdapters.push('python-adapter');
    filesAssignedByAdapter['python-adapter'] = pythonFiles.length;
  } else {
    skippedAdapters.push('python-adapter');
    filesAssignedByAdapter['python-adapter'] = 0;
  }

  let confidence: 'high' | 'medium' | 'low' = 'low';
  let confidenceReason = 'No JavaScript/TypeScript or Python source files or manifests were detected.';

  if (selectedMode === 'auto') {
    if (isMixedProject) {
      confidence = 'high';
      confidenceReason = `Auto-detected mixed-language repository (${jsTsFiles.length} JS/TS and ${pythonFiles.length} Python source files); activated both JS/TS and Python adapters.`;
    } else if (hasJsSignal && !hasPySignal) {
      confidence = computeLanguageConfidence(jsTsFiles.length, jsManifests.length);
      confidenceReason = `Auto-detected JavaScript / TypeScript (${jsTsFiles.length} source file(s), ${jsManifests.length} manifest(s)); skipped Python AST analysis.`;
    } else if (hasPySignal && !hasJsSignal) {
      confidence = computeLanguageConfidence(pythonFiles.length, pythonManifests.length);
      confidenceReason = `Auto-detected Python (${pythonFiles.length} source file(s), ${pythonManifests.length} manifest(s)); skipped JS/TS AST analysis.`;
    } else if (hasJsSignal && hasPySignal) {
      confidence = 'medium';
      confidenceReason = `Detected mixed signals across JS/TS (${jsTsFiles.length} source, ${jsManifests.length} manifest) and Python (${pythonFiles.length} source, ${pythonManifests.length} manifest).`;
    } else if (totalUnsupportedFiles > 0) {
      confidence = 'low';
      confidenceReason = `Only unsupported language files detected (${unsupportedLanguages.map((l) => `${l.name}: ${l.fileCount}`).join(', ')}); static AST security analysis is currently limited to JavaScript/TypeScript and Python.`;
    }
  } else if (selectedMode === 'javascript_typescript') {
    if (hasJsSource) {
      confidence = 'high';
      confidenceReason = `Explicit JavaScript / TypeScript mode selected (${jsTsFiles.length} JS/TS source file(s) assigned; Python adapter skipped).`;
    } else {
      confidence = 'low';
      confidenceReason = `Explicit JavaScript / TypeScript mode selected, but 0 JS/TS source files were found${hasPySource ? ` (${pythonFiles.length} Python file(s) were outside the selected scope)` : ''}.`;
    }
  } else if (selectedMode === 'python') {
    if (hasPySource) {
      confidence = 'high';
      confidenceReason = `Explicit Python mode selected (${pythonFiles.length} Python source file(s) assigned; JS/TS adapter skipped).`;
    } else if (pythonManifests.length > 0) {
      confidence = 'medium';
      confidenceReason = `Explicit Python mode selected (${pythonManifests.length} Python manifest(s) found, 0 .py source files; JS/TS adapter skipped).`;
    } else {
      confidence = 'low';
      confidenceReason = `Explicit Python mode selected, but 0 Python source files were found${hasJsSource ? ` (${jsTsFiles.length} JS/TS file(s) were outside the selected scope)` : ''}.`;
    }
  }

  const excludedCount = excludedLanguages.reduce((sum, l) => sum + l.fileCount, 0);
  const detectionDurationMs = Math.max(0, Math.round((performance.now() - t0) * 100) / 100);

  return {
    selectedMode,
    detectedLanguages,
    isMixedProject,
    confidence,
    confidenceReason,
    activateJsTs,
    activatePython,
    jsTsFiles,
    pythonFiles,
    activeAdapters,
    skippedAdapters,
    filesAssignedByAdapter,
    excludedByLanguageSelection: {
      count: excludedCount,
      languages: excludedLanguages,
      note: excludedNote,
    },
    unsupportedFiles: {
      count: totalUnsupportedFiles,
      languages: unsupportedLanguages,
    },
    detectionDurationMs,
  };
}

export function formatLanguageModeLabel(mode: LanguageSelectionMode): string {
  switch (mode) {
    case 'javascript_typescript':
      return 'JavaScript / TypeScript';
    case 'python':
      return 'Python';
    default:
      return 'Auto-detect';
  }
}

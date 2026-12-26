/**
 * One habit is one finding. `res.json({ error: err.message })` in forty handlers has one cause and one fix, so the
 * places are listed in a single finding instead of forty.
 */
import type { IngestedFile } from '../../shared/types';
import type { RawDetection } from './layer1ConfigSecrets';

/** From this many files on, a habit is the project's convention and not each file's own slip. */
const PROJECT_WIDE = 10;
const LOCAL_LOGGER = /(?:import\s+(?:\{[^}]*\b(?:logger|log)\b[^}]*\}|logger|log)\s+from\s*|(?:const|let|var)\s+(?:\{[^}]*\b(?:logger|log)\b[^}]*\}|logger|log)\s*=\s*require\(\s*)['"]((?:\.{1,2}|@|~)\/[^'"]+)['"]/;
const JSON_LINES = /\bformat\.json\(|\bpino\(|\bbunyan\.createLogger\(/;
const TEXT_LINES = /\bprintf\(|\bformat\.(?:simple|cli|prettyPrint)\(|pino-pretty/;

/** The project's own logger module a file writes through, and whether its lines are JSON (which escapes line breaks). */
function projectLogger(file: IngestedFile, files: IngestedFile[]): { path: string; json: boolean } | null {
  const from = LOCAL_LOGGER.exec(file.content)?.[1];
  if (!from) return null;
  const tail = from.replace(/^(?:\.{0,2}|@|~)\/(?:\.{1,2}\/)*/, '').replace(/\.[cm]?[jt]s$/, '');
  const module = files.find((f) => new RegExp(`(?:^|/)${tail.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:/index)?\\.[cm]?[jt]s$`).test(f.path.replace(/\\/g, '/')));
  return module ? { path: module.path, json: JSON_LINES.test(module.content) && !TEXT_LINES.test(module.content) } : null;
}

/** `unloaded`: files that count for how widespread a habit is, while nothing in them is reported. */
export function foldRepeats(detections: RawDetection[], files: IngestedFile[], unloaded: ReadonlySet<string> = new Set()): RawDetection[] {
  const judged = (d: RawDetection) => !unloaded.has(d.file) || /^SEC-/.test(d.ruleId);
  const kept: RawDetection[] = [];
  const habits = new Map<string, RawDetection[]>();
  const loggers = new Map<string, ReturnType<typeof projectLogger>>();
  const traced = new Set(detections.filter((d) => d.ruleId === 'TAINT-LOG-INJECTION').map((d) => `${d.file}:${d.line}`));
  for (const d of detections) {
    // The traced finding for the same line says more.
    if (d.ruleId === 'BE-LOG-INJECTION' && traced.has(`${d.file}:${d.line}`)) continue;
    let habit = d.repeats && `${d.ruleId}::${d.repeats}`;
    if (d.vulnFamily === 'log-injection' && /\blog(?:ger)?\.\w+\(/.test(d.evidence.snippet)) {
      if (!loggers.has(d.file)) {
        const file = files.find((f) => f.path === d.file);
        loggers.set(d.file, file ? projectLogger(file, files) : null);
      }
      const logger = loggers.get(d.file);
      if (logger?.json) continue;
      // Every line passes through one formatter: that is where line breaks are stripped, once.
      if (logger) habit = `log-injection::${logger.path}`;
    }
    if (habit) habits.set(habit, [...(habits.get(habit) ?? []), d]);
    else if (judged(d)) kept.push(d);
  }
  for (const [habit, all] of habits) {
    const wholeProject = habit.startsWith('log-injection::') || new Set(all.map((d) => d.file)).size >= PROJECT_WIDE;
    const groups = new Map<string, RawDetection[]>();
    for (const d of all.filter(judged)) groups.set(wholeProject ? '' : d.file, [...(groups.get(wholeProject ? '' : d.file) ?? []), d]);
    for (const group of groups.values()) {
      const [first, ...rest] = group.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line);
      const places = new Set(rest.map((d) => `${d.file}:${d.line}`).filter((p) => p !== `${first.file}:${first.line}`)).size;
      kept.push(places === 0 ? first : {
        ...first,
        sinkKey: habit,
        description: `${first.description} The same pattern is in ${places} more place${places === 1 ? '' : 's'}, listed as evidence.`,
        additionalEvidence: [...(first.additionalEvidence ?? []), ...rest.map((d) => d.evidence)],
      });
    }
  }
  return kept;
}

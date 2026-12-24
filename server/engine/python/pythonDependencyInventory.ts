/**
 * Phase 9 — Python Dependency & Supply-Chain Inventory Parser.
 *
 * Safely inspects Python dependency manifests and lockfiles WITHOUT installing packages
 * or executing `setup.py`:
 *   - requirements.txt / requirements-*.txt
 *   - pyproject.toml (PEP 621 `[project]`, Poetry `[tool.poetry]`)
 *   - poetry.lock
 *   - Pipfile & Pipfile.lock
 *   - uv.lock
 *
 * Reports package names, declared version constraints, resolved lockfile versions,
 * direct vs transitive classification, unresolved constraints, and parse errors.
 * Explicitly keeps dependency inventory separate from confirmed CVE vulnerability findings.
 */

import type {
  DependencyInventoryEntry,
  DependencyInventoryReport,
  IngestedFile,
} from '../../../shared/types';

function normalizePackageName(raw: string): string {
  return raw.trim().toLowerCase().replace(/[-_.]+/g, '-');
}

function splitNameAndSpec(rawLine: string): { name: string; spec: string } | null {
  // Strip environment markers (`; python_version >= "3.8"`) and inline comments
  const noComment = rawLine.split('#')[0].trim();
  if (!noComment) return null;
  if (noComment.startsWith('-')) return null; // -r, -e, --index-url, --hash
  const beforeMarker = noComment.split(';')[0].trim();
  if (!beforeMarker) return null;

  // Handle PEP 508 direct URLs `pkg @ https://...`
  const atIdx = beforeMarker.indexOf(' @ ');
  if (atIdx > 0) {
    const namePart = beforeMarker.slice(0, atIdx).replace(/\[[^\]]*\]/g, '').trim();
    const specPart = beforeMarker.slice(atIdx + 3).trim();
    return namePart ? { name: namePart, spec: `@ ${specPart}` } : null;
  }

  // Strip extras like `uvicorn[standard]>=0.20`
  const m = beforeMarker.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*(.*)$/);
  if (!m) return null;
  return { name: m[1], spec: (m[2] || '').trim() };
}

function extractExactPin(spec: string): string | undefined {
  const m = spec.match(/^==\s*([0-9][A-Za-z0-9._+-]*)$/);
  return m ? m[1] : undefined;
}

function parseRequirementsTxt(
  file: IngestedFile,
  directNames: Set<string>,
  entries: DependencyInventoryEntry[],
): void {
  const lines = file.content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const parsed = splitNameAndSpec(lines[i]);
    if (!parsed) continue;
    const norm = normalizePackageName(parsed.name);
    directNames.add(norm);
    const pinned = extractExactPin(parsed.spec);
    entries.push({
      ecosystem: 'pypi',
      packageName: parsed.name,
      declaredSpec: parsed.spec || '*',
      resolvedVersion: pinned,
      dependencyType: 'direct',
      sourceFile: file.path,
      line: i + 1,
      isPinned: Boolean(pinned),
      isUnresolvedConstraint: !pinned,
    });
  }
}

function parsePyprojectToml(
  file: IngestedFile,
  directNames: Set<string>,
  entries: DependencyInventoryEntry[],
  parseErrors: { file: string; message: string }[],
): void {
  try {
    const lines = file.content.split(/\r?\n/);
    let currentSection = '';
    let inDepsArray = false;

    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i];
      const trimmed = raw.replace(/#.*$/, '').trim();
      if (!trimmed) continue;

      const secMatch = trimmed.match(/^\[([^\]]+)\]$/);
      if (secMatch) {
        currentSection = secMatch[1].trim();
        inDepsArray = false;
        continue;
      }

      // PEP 621: `[project]` -> `dependencies = [...]`
      if (currentSection === 'project' || currentSection.startsWith('project.optional-dependencies')) {
        if (/^dependencies\s*=\s*\[/.test(trimmed) || (currentSection.startsWith('project.optional-dependencies') && trimmed.includes('['))) {
          inDepsArray = true;
        }
        if (inDepsArray) {
          for (const strMatch of trimmed.matchAll(/["']([^"']+)["']/g)) {
            const parsed = splitNameAndSpec(strMatch[1]);
            if (!parsed) continue;
            directNames.add(normalizePackageName(parsed.name));
            const pinned = extractExactPin(parsed.spec);
            entries.push({
              ecosystem: 'pypi',
              packageName: parsed.name,
              declaredSpec: parsed.spec || '*',
              resolvedVersion: pinned,
              dependencyType: 'direct',
              sourceFile: file.path,
              line: i + 1,
              isPinned: Boolean(pinned),
              isUnresolvedConstraint: !pinned,
            });
          }
          if (trimmed.includes(']')) inDepsArray = false;
        }
        continue;
      }

      // Poetry: `[tool.poetry.dependencies]` or `[tool.poetry.group.*.dependencies]`
      if (
        currentSection === 'tool.poetry.dependencies' ||
        currentSection === 'tool.poetry.dev-dependencies' ||
        /^tool\.poetry\.group\.[^.]+\.dependencies$/.test(currentSection)
      ) {
        const kv = trimmed.match(/^([A-Za-z0-9_.-]+)\s*=\s*(.+)$/);
        if (!kv) continue;
        const pkg = kv[1];
        if (pkg.toLowerCase() === 'python') continue;
        const valRaw = kv[2].trim();
        let spec = valRaw.replace(/^["']|["']$/g, '');
        if (valRaw.startsWith('{')) {
          const verM = valRaw.match(/version\s*=\s*["']([^"']+)["']/);
          spec = verM ? verM[1] : valRaw;
        }
        directNames.add(normalizePackageName(pkg));
        const pinned = /^[0-9][A-Za-z0-9._+-]*$/.test(spec) ? spec : extractExactPin(spec);
        entries.push({
          ecosystem: 'pypi',
          packageName: pkg,
          declaredSpec: spec,
          resolvedVersion: pinned,
          dependencyType: 'direct',
          sourceFile: file.path,
          line: i + 1,
          isPinned: Boolean(pinned),
          isUnresolvedConstraint: !pinned,
        });
      }
    }
  } catch (err) {
    parseErrors.push({ file: file.path, message: (err as Error).message });
  }
}

function parsePipfile(
  file: IngestedFile,
  directNames: Set<string>,
  entries: DependencyInventoryEntry[],
): void {
  const lines = file.content.split(/\r?\n/);
  let section = '';
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].replace(/#.*$/, '').trim();
    if (!trimmed) continue;
    const sec = trimmed.match(/^\[([^\]]+)\]$/);
    if (sec) {
      section = sec[1].trim().toLowerCase();
      continue;
    }
    if (section === 'packages' || section === 'dev-packages') {
      const kv = trimmed.match(/^["']?([A-Za-z0-9_.-]+)["']?\s*=\s*(.+)$/);
      if (!kv) continue;
      const pkg = kv[1];
      const spec = kv[2].trim().replace(/^["']|["']$/g, '');
      directNames.add(normalizePackageName(pkg));
      const pinned = extractExactPin(spec);
      entries.push({
        ecosystem: 'pypi',
        packageName: pkg,
        declaredSpec: spec,
        resolvedVersion: pinned,
        dependencyType: 'direct',
        sourceFile: file.path,
        line: i + 1,
        isPinned: Boolean(pinned),
        isUnresolvedConstraint: !pinned,
      });
    }
  }
}

function parsePipfileLock(
  file: IngestedFile,
  directNames: Set<string>,
  resolvedVersions: Map<string, { version: string; sourceFile: string; rawName: string }>,
  parseErrors: { file: string; message: string }[],
): void {
  try {
    const parsed = JSON.parse(file.content) as Record<string, Record<string, { version?: string }>>;
    for (const bucket of ['default', 'develop']) {
      const group = parsed[bucket];
      if (!group || typeof group !== 'object') continue;
      for (const [pkg, meta] of Object.entries(group)) {
        const ver = typeof meta?.version === 'string' ? meta.version.replace(/^==/, '') : undefined;
        if (ver) {
          resolvedVersions.set(normalizePackageName(pkg), {
            version: ver,
            sourceFile: file.path,
            rawName: pkg,
          });
        }
      }
    }
  } catch (err) {
    parseErrors.push({ file: file.path, message: `Invalid JSON in Pipfile.lock: ${(err as Error).message}` });
  }
  void directNames;
}

function parseTomlPackageLock(
  file: IngestedFile,
  resolvedVersions: Map<string, { version: string; sourceFile: string; rawName: string }>,
  parseErrors: { file: string; message: string }[],
): void {
  try {
    const lines = file.content.split(/\r?\n/);
    let inPackage = false;
    let curName = '';
    let curVersion = '';

    const flush = () => {
      if (curName && curVersion) {
        resolvedVersions.set(normalizePackageName(curName), {
          version: curVersion,
          sourceFile: file.path,
          rawName: curName,
        });
      }
      curName = '';
      curVersion = '';
    };

    for (const line of lines) {
      const trimmed = line.trim();
      if (trimmed === '[[package]]') {
        flush();
        inPackage = true;
        continue;
      }
      if (trimmed.startsWith('[') && trimmed !== '[[package]]') {
        if (!trimmed.startsWith('[package.')) {
          flush();
          inPackage = false;
        }
        continue;
      }
      if (!inPackage) continue;
      const nm = trimmed.match(/^name\s*=\s*["']([^"']+)["']/);
      if (nm) curName = nm[1];
      const vm = trimmed.match(/^version\s*=\s*["']([^"']+)["']/);
      if (vm) curVersion = vm[1];
    }
    flush();
  } catch (err) {
    parseErrors.push({ file: file.path, message: (err as Error).message });
  }
}

export function buildPythonDependencyInventory(files: IngestedFile[]): DependencyInventoryReport | undefined {
  const manifestFiles: string[] = [];
  const lockfiles: string[] = [];
  const directEntries: DependencyInventoryEntry[] = [];
  const directNames = new Set<string>();
  const resolvedFromLocks = new Map<string, { version: string; sourceFile: string; rawName: string }>();
  const parseErrors: { file: string; message: string }[] = [];

  for (const f of files) {
    const base = f.path.replace(/\\/g, '/').split('/').pop()?.toLowerCase() || '';
    if (/^requirements(?:-[a-z0-9_.-]+)?\.txt$/.test(base)) {
      manifestFiles.push(f.path);
      parseRequirementsTxt(f, directNames, directEntries);
    } else if (base === 'pyproject.toml') {
      manifestFiles.push(f.path);
      parsePyprojectToml(f, directNames, directEntries, parseErrors);
    } else if (base === 'pipfile') {
      manifestFiles.push(f.path);
      parsePipfile(f, directNames, directEntries);
    } else if (base === 'pipfile.lock') {
      lockfiles.push(f.path);
      parsePipfileLock(f, directNames, resolvedFromLocks, parseErrors);
    } else if (base === 'poetry.lock' || base === 'uv.lock') {
      lockfiles.push(f.path);
      parseTomlPackageLock(f, resolvedFromLocks, parseErrors);
    }
  }

  if (manifestFiles.length === 0 && lockfiles.length === 0) {
    return undefined;
  }

  // Merge resolved lockfile versions into direct entries & append transitive lockfile packages
  const finalByNorm = new Map<string, DependencyInventoryEntry>();
  for (const entry of directEntries) {
    const norm = normalizePackageName(entry.packageName);
    const locked = resolvedFromLocks.get(norm);
    if (locked && !entry.resolvedVersion) {
      entry.resolvedVersion = locked.version;
      entry.isPinned = true;
      entry.isUnresolvedConstraint = false;
    }
    if (!finalByNorm.has(norm)) {
      finalByNorm.set(norm, entry);
    }
  }

  for (const [norm, locked] of resolvedFromLocks.entries()) {
    if (!finalByNorm.has(norm)) {
      finalByNorm.set(norm, {
        ecosystem: 'pypi',
        packageName: locked.rawName,
        resolvedVersion: locked.version,
        dependencyType: directNames.size > 0 ? 'transitive' : 'unknown',
        sourceFile: locked.sourceFile,
        isPinned: true,
        isUnresolvedConstraint: false,
      });
    }
  }

  const entries = Array.from(finalByNorm.values()).sort((a, b) =>
    a.packageName.localeCompare(b.packageName),
  );
  const directCount = entries.filter((e) => e.dependencyType === 'direct').length;
  const transitiveCount = entries.filter((e) => e.dependencyType === 'transitive').length;
  const unresolvedConstraintCount = entries.filter((e) => e.isUnresolvedConstraint).length;

  return {
    ecosystem: 'pypi',
    manifestFiles,
    lockfiles,
    entries,
    directCount,
    transitiveCount,
    unresolvedConstraintCount,
    parseErrors,
    advisoryLookup: {
      mode: 'offline',
      attempted: false,
      completed: false,
      queriedPackages: 0,
      skippedUnresolvedConstraints: unresolvedConstraintCount,
      advisoriesFound: 0,
    },
    note:
      'Python dependency inventory parsed statically from manifests/lockfiles without installing packages. Dependency inventory is reported separately from confirmed CVE/advisory findings; advisory lookups are offline by default and exact resolved versions can be checked via opt-in OSV.dev PyPI lookup.',
  };
}

export interface PyPiOsvLookupOptions {
  onlineLookup?: boolean;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  endpointUrl?: string;
}

interface OsvBatchQueryResponse {
  results?: Array<{
    vulns?: Array<{
      id?: string;
      summary?: string;
      aliases?: string[];
      database_specific?: { severity?: string };
      references?: Array<{ url?: string }>;
    }>;
  }>;
}

/**
 * Phase 10 — Optional online OSV.dev PyPI advisory lookup.
 *
 * Strictly opt-in (`onlineLookup: true`):
 *  - Only queries packages with an exact `resolvedVersion` (pinned or lockfile-resolved).
 *  - Skips unresolved version constraints and reports `skippedUnresolvedConstraints` explicitly.
 *  - Never fabricates results or claims advisories were checked when offline or on network failure.
 */
export async function enrichPythonDependencyInventoryWithOsv(
  inventory: DependencyInventoryReport | undefined,
  options?: PyPiOsvLookupOptions,
): Promise<DependencyInventoryReport | undefined> {
  if (!inventory) return undefined;

  const skippedUnresolved = inventory.entries.filter((e) => !e.resolvedVersion).length;

  if (!options?.onlineLookup) {
    return {
      ...inventory,
      advisoryLookup: {
        mode: 'offline',
        attempted: false,
        completed: false,
        queriedPackages: 0,
        skippedUnresolvedConstraints: skippedUnresolved,
        advisoriesFound: 0,
      },
    };
  }

  const resolvedEntries = inventory.entries.filter((e) => Boolean(e.resolvedVersion));
  if (resolvedEntries.length === 0) {
    return {
      ...inventory,
      advisoryLookup: {
        mode: 'online_osv',
        attempted: false,
        completed: true,
        checkedAt: new Date().toISOString(),
        queriedPackages: 0,
        skippedUnresolvedConstraints: skippedUnresolved,
        advisoriesFound: 0,
        advisories: [],
      },
      note:
        'Opt-in PyPI OSV lookup enabled, but no dependencies have exact pinned or lockfile-resolved versions; unresolved constraints were not queried.',
    };
  }

  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  const endpoint = options.endpointUrl || 'https://api.osv.dev/v1/querybatch';
  const timeoutMs = options.timeoutMs ?? 8000;

  if (typeof fetchFn !== 'function') {
    return {
      ...inventory,
      advisoryLookup: {
        mode: 'online_osv',
        attempted: false,
        completed: false,
        queriedPackages: 0,
        skippedUnresolvedConstraints: skippedUnresolved,
        advisoriesFound: 0,
        error: 'Fetch API unavailable in runtime; PyPI OSV advisory lookup was not executed.',
      },
    };
  }

  const advisories: NonNullable<NonNullable<DependencyInventoryReport['advisoryLookup']>['advisories']> = [];
  const BATCH_SIZE = 100;

  try {
    for (let offset = 0; offset < resolvedEntries.length; offset += BATCH_SIZE) {
      const batch = resolvedEntries.slice(offset, offset + BATCH_SIZE);
      const queries = batch.map((e) => ({
        package: { name: e.packageName, ecosystem: 'PyPI' },
        version: e.resolvedVersion!,
      }));

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      let resp: Response;
      try {
        resp = await fetchFn(endpoint, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ queries }),
          signal: controller.signal,
        });
      } finally {
        clearTimeout(timer);
      }

      if (!resp.ok) {
        return {
          ...inventory,
          advisoryLookup: {
            mode: 'online_osv',
            attempted: true,
            completed: false,
            queriedPackages: offset,
            skippedUnresolvedConstraints: skippedUnresolved,
            advisoriesFound: advisories.length,
            error: `OSV.dev PyPI lookup returned HTTP ${resp.status}.`,
          },
        };
      }

      const data = (await resp.json()) as OsvBatchQueryResponse;
      if (!Array.isArray(data.results)) throw new Error('response had no results array');
      const results = data.results;
      for (let i = 0; i < batch.length; i++) {
        const entry = batch[i];
        const vulns = results[i]?.vulns || [];
        for (const v of vulns) {
          if (!v.id) continue;
          advisories.push({
            advisoryId: v.id,
            packageName: entry.packageName,
            resolvedVersion: entry.resolvedVersion!,
            summary: v.summary || 'PyPI advisory matched in OSV.dev',
            severity: v.database_specific?.severity || 'UNKNOWN',
            fixedVersions: [],
            sourceFile: entry.sourceFile,
          });
        }
      }
    }

    return {
      ...inventory,
      advisoryLookup: {
        mode: 'online_osv',
        attempted: true,
        completed: true,
        checkedAt: new Date().toISOString(),
        queriedPackages: resolvedEntries.length,
        skippedUnresolvedConstraints: skippedUnresolved,
        advisoriesFound: advisories.length,
        advisories,
      },
      note:
        `Queried OSV.dev (PyPI) for ${resolvedEntries.length} exact resolved package(s) and found ${advisories.length} advisory record(s).` +
        (skippedUnresolved > 0
          ? ` Skipped ${skippedUnresolved} package(s) with unresolved version constraints.`
          : ''),
    };
  } catch (err) {
    return {
      ...inventory,
      advisoryLookup: {
        mode: 'online_osv',
        attempted: true,
        completed: false,
        queriedPackages: 0,
        skippedUnresolvedConstraints: skippedUnresolved,
        advisoriesFound: 0,
        error: `OSV.dev PyPI lookup failed: ${(err as Error).message}`,
      },
    };
  }
}


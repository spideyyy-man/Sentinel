export const INGESTION_LIMITS = {
  maxUploadBytes: 25 * 1024 * 1024, // 25 MB compressed ZIP archive upload limit
  maxUncompressedBytes: 60 * 1024 * 1024, // 60 MB total project text ceiling
  maxFileBytes: 1.5 * 1024 * 1024, // 1.5 MB per individual source/config file
  maxFiles: 800, // Maximum analyzable source/config files
  maxTotalEntriesSeen: 20000, // Hard DoS guard on total raw entries inspected
  maxCompressionRatio: 100,
  uploadTimeoutMs: 60_000,
};

export const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  '.hg',
  '.svn',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.turbo',
  '.parcel-cache',
  'out',
  '.output',
  'coverage',
  '.cache',
  '__pycache__',
  '.pytest_cache',
  '.mypy_cache',
  '.venv',
  'venv',
  'vendor',
  '.playwright-cli',
  '.idea',
  '.vscode',
  '.gradle',
  'target',
  'Pods',
]);

export const BINARY_EXTENSIONS = new Set([
  // Images
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp', '.ico', '.tif', '.tiff', '.avif', '.heic', '.psd', '.svg',
  // Fonts
  '.woff', '.woff2', '.ttf', '.otf', '.eot',
  // Audio & video
  '.mp4', '.mov', '.avi', '.mkv', '.webm', '.m4v', '.mp3', '.wav', '.ogg', '.flac', '.m4a', '.aac',
  // Archives & packages
  '.zip', '.tar', '.gz', '.tgz', '.bz2', '.xz', '.7z', '.rar', '.jar', '.war', '.ear', '.apk', '.ipa', '.dmg',
  // Executables, bytecode, databases, 3D models & large artifacts
  '.exe', '.dll', '.so', '.dylib', '.wasm', '.bin', '.dat', '.class', '.o', '.a', '.pyc', '.pyo',
  '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
  '.sqlite', '.sqlite3', '.db', '.mdb',
  '.glb', '.gltf', '.fbx', '.obj', '.hdr', '.exr',
  '.map',
]);

export const TEXT_EXTENSIONS = new Set([
  '.ts', '.tsx', '.mts', '.cts',
  '.js', '.jsx', '.mjs', '.cjs',
  '.json', '.jsonc', '.json5',
  '.yaml', '.yml', '.toml', '.ini', '.conf', '.cfg', '.properties', '.xml',
  '.lock',
  '.env', '.example', '.sample', '.local', '.development', '.production', '.staging', '.test',
  '.html', '.htm', '.ejs', '.j2', '.jinja', '.jinja2', '.css', '.scss', '.sass', '.less',
  '.vue', '.svelte', '.astro', '.pug', '.jade', '.hbs', '.handlebars', '.marko',
  '.sql', '.graphql', '.gql', '.prisma',
  '.py', '.rb', '.go', '.java', '.kt', '.kts', '.php', '.rs', '.cs', '.swift',
  '.sh', '.bash', '.zsh',
  // Private keys are committed under these names.
  '.key', '.pem',
  '.md', '.txt', '.npmrc', '.yarnrc', '.tf', '.hcl',
]);

export const TEXT_BASENAMES = new Set([
  'dockerfile',
  'docker-compose.yml',
  'docker-compose.yaml',
  'compose.yml',
  'compose.yaml',
  'package.json',
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lock',
  '.env',
  '.env.local',
  '.env.production',
  '.env.development',
  '.env.staging',
  '.env.test',
  '.env.example',
  '.npmrc',
  '.yarnrc',
  '.yarnrc.yml',
  'makefile',
  'procfile',
  'caddyfile',
  'nginx.conf',
  'gemfile',
  'gemfile.lock',
  'pipfile',
  'pipfile.lock',
  'requirements.txt',
  'pyproject.toml',
  'poetry.lock',
  'uv.lock',
  'setup.py',
  'setup.cfg',
  'go.mod',
  'go.sum',
  'cargo.toml',
  'cargo.lock',
  'composer.json',
  'composer.lock',
  'pom.xml',
  'build.gradle',
]);

export function isIgnoredDirectoryName(segment: string): boolean {
  return IGNORED_DIRS.has(segment);
}

export function sanitizeRelativePath(
  rawPath: string,
): { ok: true; normalized: string } | { ok: false; reason: string } {
  if (!rawPath || rawPath.includes('\0')) {
    return { ok: false, reason: 'Null byte or empty path rejected' };
  }
  const unified = rawPath.replace(/\\/g, '/').replace(/^\/+/, '');
  if (rawPath.startsWith('/') || /^[a-zA-Z]:/.test(rawPath)) {
    return { ok: false, reason: `Absolute path rejected: ${rawPath}` };
  }
  const segments = unified.split('/').filter((s) => s.length > 0 && s !== '.');
  if (segments.length === 0) {
    return { ok: false, reason: 'Empty path after normalization' };
  }
  for (const seg of segments) {
    if (seg === '..') {
      return { ok: false, reason: `Path traversal segment rejected: ${rawPath}` };
    }
  }
  return { ok: true, normalized: segments.join('/') };
}

export type PathFilterDecision =
  | { accepted: true }
  | { accepted: false; reason: string; category: 'ignored_dir' | 'binary_asset' | 'unsupported_file' };

export function classifyPathForIngestion(normalizedPath: string): PathFilterDecision {
  const parts = normalizedPath.split('/');
  // Check directory segments (all segments before filename) and filename for ignored dirs
  for (let i = 0; i < parts.length; i++) {
    if (IGNORED_DIRS.has(parts[i])) {
      return {
        accepted: false,
        reason: `Ignored build/dependency directory (${parts[i]})`,
        category: 'ignored_dir',
      };
    }
  }

  const rawBasename = parts[parts.length - 1];
  const basename = rawBasename.toLowerCase();

  if (basename === '.ds_store' || basename === 'thumbs.db') {
    return {
      accepted: false,
      reason: 'Skipped OS metadata artifact',
      category: 'binary_asset',
    };
  }

  if (
    TEXT_BASENAMES.has(basename) ||
    basename.startsWith('.env') ||
    basename.startsWith('dockerfile')
  ) {
    return { accepted: true };
  }

  if (/\.(?:min|bundle)\.(?:js|mjs|cjs)$/.test(basename)) {
    return {
      accepted: false,
      reason: 'Skipped minified vendor bundle',
      category: 'unsupported_file',
    };
  }

  const dotIdx = basename.lastIndexOf('.');
  if (dotIdx <= 0) {
    return {
      accepted: false,
      reason: 'Skipped extensionless or hidden non-config file',
      category: 'unsupported_file',
    };
  }

  const ext = basename.slice(dotIdx);
  if (BINARY_EXTENSIONS.has(ext)) {
    return {
      accepted: false,
      reason: `Skipped binary/media asset (${ext})`,
      category: 'binary_asset',
    };
  }

  if (!TEXT_EXTENSIONS.has(ext)) {
    return {
      accepted: false,
      reason: `Skipped non-source file (${ext})`,
      category: 'unsupported_file',
    };
  }

  return { accepted: true };
}

/**
 * Deterministic security-relevance priority for ingestion ordering (lower = higher priority).
 * Ensures manifests, routes, backend/auth/lib code, and application source files are always
 * analyzed before docs, tests, i18n translations, and static data fixtures when a large
 * repository approaches the analyzable-files safety ceiling.
 */
export function computeIngestionPriority(normalizedPath: string): number {
  const lower = normalizedPath.replace(/\\/g, '/').toLowerCase();
  const parts = lower.split('/');
  const basename = parts[parts.length - 1] || lower;

  // 1. Critical dependency manifests, env files & container configs
  if (
    basename === 'package.json' ||
    basename === 'package-lock.json' ||
    basename === 'pnpm-lock.yaml' ||
    basename === 'yarn.lock' ||
    basename === 'bun.lock' ||
    basename === 'pnpm-workspace.yaml' ||
    basename === 'pyproject.toml' ||
    basename === 'poetry.lock' ||
    basename === 'pipfile' ||
    basename === 'pipfile.lock' ||
    basename === 'uv.lock' ||
    basename === 'setup.py' ||
    basename === 'setup.cfg' ||
    /^requirements(?:-[a-z0-9_.-]+)?\.txt$/.test(basename) ||
    basename.startsWith('.env') ||
    basename.startsWith('dockerfile') ||
    basename === 'docker-compose.yml' ||
    basename === 'docker-compose.yaml' ||
    basename === 'compose.yml' ||
    basename === 'compose.yaml' ||
    basename === 'nginx.conf' ||
    basename === '.npmrc'
  ) {
    return 10;
  }

  // 6. Documentation & stylesheets lowest priority
  if (
    lower.endsWith('.md') ||
    lower.endsWith('.txt') ||
    lower.endsWith('.css') ||
    lower.endsWith('.scss') ||
    lower.endsWith('.sass') ||
    lower.endsWith('.less') ||
    parts.some((p) => p === 'docs' || p === 'doc' || p === 'documentation')
  ) {
    return 90;
  }

  // 5. Tests, specs, static fixture/translation directories
  if (
    parts.some(
      (p) =>
        p === 'test' ||
        p === 'tests' ||
        p === '__tests__' ||
        p === 'spec' ||
        p === 'specs' ||
        p === 'cypress' ||
        p === 'e2e' ||
        p === 'i18n' ||
        p === 'locales' ||
        p === 'locale' ||
        p === 'fixtures' ||
        p === 'mocks' ||
        p === '__mocks__' ||
        p === 'codefixes' ||
        p === 'examples',
    ) ||
    lower.startsWith('data/static/') ||
    /\.(?:test|spec)\.[a-z0-9]+$/.test(basename) ||
    /^test_[a-z0-9_]+\.py$/.test(basename) ||
    /_test\.py$/.test(basename)
  ) {
    return 80;
  }

  const isJsTs = /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs)$/.test(basename);
  const isPython = basename.endsWith('.py');
  const isTemplate =
    /\.(?:ejs|j2|jinja|jinja2)$/.test(basename) ||
    ((basename.endsWith('.html') || basename.endsWith('.htm')) &&
      parts.some((p) => p === 'templates' || p === 'template'));

  // 2. High-value backend/API/route/auth/core JS/TS and Python modules
  if (
    (isJsTs || isPython) &&
    (parts.length <= 2 ||
      parts.some(
        (p) =>
          p === 'routes' ||
          p === 'route' ||
          p === 'routers' ||
          p === 'router' ||
          p === 'views' ||
          p === 'view' ||
          p === 'server' ||
          p === 'backend' ||
          p === 'api' ||
          p === 'controllers' ||
          p === 'controller' ||
          p === 'middleware' ||
          p === 'middlewares' ||
          p === 'auth' ||
          p === 'lib' ||
          p === 'models' ||
          p === 'services' ||
          p === 'repositories' ||
          p === 'config' ||
          p === 'settings' ||
          p === 'app',
      ))
  ) {
    return 20;
  }

  // 2.5. Server-side templates (EJS / Jinja2 / Django Templates)
  if (isTemplate) {
    return 25;
  }

  // 3. Frontend & remaining JS/TS/Python/Vue/Svelte source files
  if (isJsTs || isPython || /\.(?:vue|svelte|astro)$/.test(basename)) {
    return 30;
  }

  // 4. Other configs & source languages
  return 50;
}

export function looksLikeBinaryBytes(buffer: Uint8Array): boolean {
  const sampleLen = Math.min(buffer.length, 4096);
  let suspicious = 0;
  for (let i = 0; i < sampleLen; i++) {
    const b = buffer[i];
    if (b === 0) return true;
    // Allow tab (9), LF (10), VT (11), FF (12), CR (13), ESC (27)
    if (b < 7 || (b > 14 && b < 32 && b !== 27)) {
      suspicious++;
    }
  }
  return sampleLen > 0 && suspicious / sampleLen > 0.25;
}

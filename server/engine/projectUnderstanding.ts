import type { DetectedRoute, IngestionResult, ProjectIntelligence } from '../../shared/types';
import { getMemberName, getStringValue, nodeLine, nodeText, parseSourceAst, walkAst, type AstNode } from './astParser';

const LANGUAGE_MAP: Record<string, { name: string; supported: 'full' | 'partial' | 'unsupported' }> = {
  '.ts': { name: 'TypeScript', supported: 'full' },
  '.tsx': { name: 'TypeScript (React)', supported: 'full' },
  '.js': { name: 'JavaScript', supported: 'full' },
  '.jsx': { name: 'JavaScript (React)', supported: 'full' },
  '.mjs': { name: 'JavaScript (ESM)', supported: 'full' },
  '.cjs': { name: 'JavaScript (CJS)', supported: 'full' },
  '.json': { name: 'JSON / Config', supported: 'partial' },
  '.sql': { name: 'SQL', supported: 'partial' },
  '.py': { name: 'Python', supported: 'full' },
  '.go': { name: 'Go', supported: 'unsupported' },
  '.java': { name: 'Java', supported: 'unsupported' },
  '.rb': { name: 'Ruby', supported: 'unsupported' },
  '.php': { name: 'PHP', supported: 'unsupported' },
  '.rs': { name: 'Rust', supported: 'unsupported' },
  '.cs': { name: 'C#', supported: 'unsupported' },
};

const HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'all']);

export function analyzeProjectStructure(ingestion: IngestionResult): ProjectIntelligence {
  const langCounts = new Map<string, { count: number; supported: 'full' | 'partial' | 'unsupported' }>();
  const frameworks: ProjectIntelligence['frameworks'] = [];
  const databases: ProjectIntelligence['databases'] = [];
  const lockfiles: string[] = [];
  const configFiles: string[] = [];
  const routes: DetectedRoute[] = [];
  const middlewareFiles = new Set<string>();
  const authMechanisms = new Set<string>();
  const externalIntegrations = new Set<string>();
  let dependencyCount = 0;
  let devDependencyCount = 0;
  let fileOperationCount = 0;

  const seenFrameworks = new Set<string>();
  const seenDatabases = new Set<string>();

  const addFramework = (name: string, layer: 'frontend' | 'backend' | 'fullstack' | 'build', version?: string) => {
    if (!seenFrameworks.has(name)) {
      seenFrameworks.add(name);
      frameworks.push({ name, layer, version });
    }
  };

  const addDatabase = (name: string, evidence: string) => {
    if (!seenDatabases.has(name)) {
      seenDatabases.add(name);
      databases.push({ name, evidence });
    }
  };

  for (const file of ingestion.files) {
    const lowerPath = file.path.toLowerCase();
    const basename = lowerPath.split('/').pop() || lowerPath;
    const dotIdx = basename.lastIndexOf('.');
    const ext = dotIdx >= 0 ? basename.slice(dotIdx) : '';

    if (LANGUAGE_MAP[ext]) {
      const meta = LANGUAGE_MAP[ext];
      const existing = langCounts.get(meta.name);
      if (existing) existing.count++;
      else langCounts.set(meta.name, { count: 1, supported: meta.supported });
    }

    if (
      basename === 'package-lock.json' ||
      basename === 'yarn.lock' ||
      basename === 'pnpm-lock.yaml' ||
      basename === 'bun.lock' ||
      basename === 'poetry.lock' ||
      basename === 'pipfile.lock' ||
      basename === 'uv.lock'
    ) {
      lockfiles.push(file.path);
    }

    if (
      basename.startsWith('.env') ||
      basename.startsWith('dockerfile') ||
      basename.includes('docker-compose') ||
      basename === 'tsconfig.json' ||
      basename.startsWith('vite.config') ||
      basename.startsWith('next.config') ||
      basename === '.npmrc' ||
      basename === 'package.json' ||
      basename === 'pyproject.toml' ||
      basename === 'pipfile' ||
      basename === 'setup.py' ||
      basename === 'setup.cfg' ||
      /^requirements(?:-[a-z0-9_.-]+)?\.txt$/.test(basename)
    ) {
      configFiles.push(file.path);
    }

    if (basename === 'package.json') {
      try {
        const pkg = JSON.parse(file.content) as {
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
        };
        const deps = pkg.dependencies || {};
        const devDeps = pkg.devDependencies || {};
        dependencyCount += Object.keys(deps).length;
        devDependencyCount += Object.keys(devDeps).length;
        const allDeps = { ...deps, ...devDeps };

        if (allDeps.react) addFramework('React', 'frontend', allDeps.react);
        if (allDeps.next) addFramework('Next.js', 'fullstack', allDeps.next);
        if (allDeps.vue) addFramework('Vue', 'frontend', allDeps.vue);
        if (allDeps.express) addFramework('Express', 'backend', allDeps.express);
        if (allDeps.fastify) addFramework('Fastify', 'backend', allDeps.fastify);
        if (allDeps['@nestjs/core']) addFramework('NestJS', 'backend', allDeps['@nestjs/core']);
        if (allDeps.vite) addFramework('Vite', 'build', allDeps.vite);

        if (allDeps.pg || allDeps.postgres || allDeps['@vercel/postgres']) {
          addDatabase('PostgreSQL', `${file.path} (pg/postgres dependency)`);
        }
        if (allDeps.prisma || allDeps['@prisma/client']) {
          addDatabase('Prisma ORM', `${file.path} (@prisma/client)`);
        }
        if (allDeps['drizzle-orm']) {
          addDatabase('Drizzle ORM', `${file.path} (drizzle-orm)`);
        }
        if (allDeps.mongoose || allDeps.mongodb) {
          addDatabase('MongoDB', `${file.path} (mongodb/mongoose)`);
        }
        if (allDeps.mysql2 || allDeps.mysql) {
          addDatabase('MySQL', `${file.path} (mysql)`);
        }
        if (allDeps['better-sqlite3'] || allDeps.sqlite3) {
          addDatabase('SQLite', `${file.path} (sqlite)`);
        }

        if (allDeps.jsonwebtoken || allDeps.jose) authMechanisms.add('JWT');
        if (allDeps.passport) authMechanisms.add('Passport.js');
        if (allDeps['express-session']) authMechanisms.add('Express Session');
        if (allDeps.bcrypt || allDeps.bcryptjs || allDeps.argon2) authMechanisms.add('Adaptive Password Hashing');
        if (allDeps.stripe) externalIntegrations.add('Stripe API');
        if (allDeps['@aws-sdk/client-s3'] || allDeps['aws-sdk']) externalIntegrations.add('AWS SDK');
        if (allDeps.axios) externalIntegrations.add('Axios HTTP Client');
      } catch {
        // Handled by Layer 4
      }
    }

    if (lowerPath.includes('middleware')) {
      middlewareFiles.add(file.path);
    }

    if (['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'].includes(ext)) {
      const ast = parseSourceAst(file.content, file.path);
      if (ast) {
        walkAst(ast, (node) => {
          if (node.type === 'CallExpression') {
            const callee = node.callee as AstNode | undefined;
            const args = (node.arguments as AstNode[] | undefined) || [];
            if (callee?.type === 'MemberExpression') {
              const propName = (getMemberName(callee) || '').toLowerCase();
              const objText = nodeText(file.content, callee.object as AstNode).toLowerCase();

              if (
                HTTP_METHODS.has(propName) &&
                (objText.includes('app') || objText.includes('router') || objText.includes('fastify')) &&
                args.length >= 2
              ) {
                const routePath = getStringValue(args[0]);
                if (routePath) {
                  const middleArgs = args.slice(1, -1).map((a) => nodeText(file.content, a).toLowerCase());
                  const hasAuth = middleArgs.some((m) =>
                    /(auth|protect|verify|guard|session|jwt|admin|require)/.test(m),
                  );
                  routes.push({
                    method: propName.toUpperCase(),
                    path: routePath,
                    file: file.path,
                    line: nodeLine(node),
                    hasAuthMiddleware: hasAuth,
                  });
                }
              }

              if (
                (objText === 'fs' || objText.endsWith('.promises')) &&
                /^(readfile|writefile|readfilesync|writefilesync|unlink|rm|createwritestream|createreadstream)/.test(
                  propName,
                )
              ) {
                fileOperationCount++;
              }
            }

            if (callee?.type === 'Identifier' && callee.name === 'fetch') {
              externalIntegrations.add('Fetch HTTP API');
            }
          }
        });
      }

      if (/postgres:\/\//i.test(file.content)) addDatabase('PostgreSQL', `${file.path} (connection string)`);
      if (/mongodb(\+srv)?:\/\//i.test(file.content)) addDatabase('MongoDB', `${file.path} (connection string)`);
      if (/jwt\.(sign|verify|decode)/i.test(file.content)) authMechanisms.add('JWT');
    }
  }

  const languages = Array.from(langCounts.entries())
    .map(([name, info]) => ({ name, fileCount: info.count, supported: info.supported }))
    .sort((a, b) => b.fileCount - a.fileCount);

  const unsupportedEcosystemWarnings: string[] = [];
  const unsupportedLangs = languages.filter((l) => l.supported === 'unsupported');
  if (unsupportedLangs.length > 0) {
    unsupportedEcosystemWarnings.push(
      `Detected ${unsupportedLangs.map((l) => `${l.name} (${l.fileCount} files)`).join(', ')}. Sentinel deep AST and cross-file taint analysis supports TypeScript/JavaScript (React, Node.js, Express) and Python (Flask, Django, FastAPI); other languages receive secret and configuration checks only.`,
    );
  }
  if (languages.filter((l) => l.supported === 'full').length === 0) {
    unsupportedEcosystemWarnings.push(
      'No TypeScript, JavaScript, or Python source files were found. AST and cross-file taint engines had no supported source files to inspect.',
    );
  }

  return {
    projectName: ingestion.projectName,
    sourceType: ingestion.sourceType,
    sourceLabel: ingestion.sourceLabel,
    totalFilesIngested: ingestion.totalFilesSeen,
    analyzableFiles: ingestion.files.length,
    skippedFiles: ingestion.skippedFiles,
    skippedReasons: ingestion.skippedReasons,
    totalBytes: ingestion.totalBytes,
    languages,
    frameworks,
    databases,
    dependencyCount,
    devDependencyCount,
    lockfiles,
    configFiles,
    routes,
    middlewareFiles: Array.from(middlewareFiles),
    authMechanisms: Array.from(authMechanisms),
    fileOperationCount,
    externalIntegrations: Array.from(externalIntegrations),
    unsupportedEcosystemWarnings,
  };
}

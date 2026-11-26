export type StorageProviderKind = 'sqlite' | 'postgres';

export interface PostgresConnectionSettings {
  connectionString?: string;
  host?: string;
  port?: number;
  database?: string;
  user?: string;
  password?: string;
  sslMode?: string;
  cloudSqlConnectionName?: string;
  poolMax: number;
  idleTimeoutMs: number;
  connectionTimeoutMs: number;
  statementTimeoutMs: number;
}

export interface RuntimeGovernanceConfig {
  maxActiveScansPerWorkspace: number;
  maxGlobalActiveScans: number;
  scanRateLimitMax: number;
  scanRateLimitWindowMs: number;
  geminiRateLimitMax: number;
  geminiRateLimitWindowMs: number;
}

export interface RuntimeConfigSummary {
  ok: boolean;
  isProd: boolean;
  storageProvider: StorageProviderKind;
  allowSingleInstanceSqliteInProd: boolean;
  sessionSecretConfigured: boolean;
  sessionSecretStrength: 'strong' | 'weak' | 'missing';
  postgresConfigured: boolean;
  postgresConnectionMode: 'database-url' | 'cloud-sql-socket' | 'pg-env' | 'none';
  geminiConfigured: boolean;
  githubTokenConfigured: boolean;
  cloudRunService: string | null;
  cloudRunRevision: string | null;
  governance: RuntimeGovernanceConfig;
  errors: string[];
  warnings: string[];
}

const PLACEHOLDER_SECRETS = new Set([
  'my_session_secret',
  'change-me',
  'changeme',
  'sentinel-dev-secret',
  'replace-with-random-secret',
  'secret',
  'password',
]);

function clampInt(raw: string | undefined, fallback: number, min: number, max: number): number {
  const parsed = Number(raw);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(parsed)));
}

export function resolvePostgresSettings(
  env: NodeJS.ProcessEnv = process.env,
): { configured: boolean; mode: RuntimeConfigSummary['postgresConnectionMode']; settings: PostgresConnectionSettings } {
  const poolMax = clampInt(env.SENTINEL_PG_POOL_MAX, 10, 1, 50);
  const idleTimeoutMs = clampInt(env.SENTINEL_PG_IDLE_TIMEOUT_MS, 30_000, 1_000, 300_000);
  const connectionTimeoutMs = clampInt(env.SENTINEL_PG_CONN_TIMEOUT_MS, 5_000, 500, 60_000);
  const statementTimeoutMs = clampInt(env.SENTINEL_PG_STATEMENT_TIMEOUT_MS, 15_000, 1_000, 120_000);
  const sslMode = env.PGSSLMODE?.trim() || undefined;

  const databaseUrl = env.DATABASE_URL?.trim();
  if (databaseUrl) {
    return {
      configured: true,
      mode: 'database-url',
      settings: {
        connectionString: databaseUrl,
        sslMode,
        poolMax,
        idleTimeoutMs,
        connectionTimeoutMs,
        statementTimeoutMs,
      },
    };
  }

  const cloudSqlName = env.CLOUD_SQL_CONNECTION_NAME?.trim();
  if (cloudSqlName && env.PGUSER?.trim() && env.PGDATABASE?.trim()) {
    return {
      configured: true,
      mode: 'cloud-sql-socket',
      settings: {
        host: `/cloudsql/${cloudSqlName}`,
        database: env.PGDATABASE.trim(),
        user: env.PGUSER.trim(),
        password: env.PGPASSWORD,
        cloudSqlConnectionName: cloudSqlName,
        poolMax,
        idleTimeoutMs,
        connectionTimeoutMs,
        statementTimeoutMs,
      },
    };
  }

  if (env.PGHOST?.trim() && env.PGUSER?.trim() && env.PGDATABASE?.trim()) {
    return {
      configured: true,
      mode: 'pg-env',
      settings: {
        host: env.PGHOST.trim(),
        port: clampInt(env.PGPORT, 5432, 1, 65535),
        database: env.PGDATABASE.trim(),
        user: env.PGUSER.trim(),
        password: env.PGPASSWORD,
        sslMode,
        poolMax,
        idleTimeoutMs,
        connectionTimeoutMs,
        statementTimeoutMs,
      },
    };
  }

  return {
    configured: false,
    mode: 'none',
    settings: {
      poolMax,
      idleTimeoutMs,
      connectionTimeoutMs,
      statementTimeoutMs,
    },
  };
}

export function evaluateSessionSecret(
  env: NodeJS.ProcessEnv = process.env,
): { configured: boolean; strength: 'strong' | 'weak' | 'missing' } {
  const secret = env.SENTINEL_SESSION_SECRET?.trim() || '';
  if (!secret) {
    return { configured: false, strength: 'missing' };
  }
  const lower = secret.toLowerCase();
  const isPlaceholder =
    PLACEHOLDER_SECRETS.has(lower) ||
    lower.startsWith('my_') ||
    lower.includes('placeholder') ||
    /^(.)\1+$/.test(secret);
  if (secret.length < 32 || isPlaceholder) {
    return { configured: true, strength: 'weak' };
  }
  return { configured: true, strength: 'strong' };
}

export function validateRuntimeConfig(
  env: NodeJS.ProcessEnv = process.env,
  options?: { explicitRepositoryOverride?: boolean },
): RuntimeConfigSummary {
  const isProd = env.NODE_ENV === 'production';
  const rawProvider = env.SENTINEL_STORAGE_PROVIDER?.trim().toLowerCase();
  const allowSingleInstanceSqliteInProd = env.SENTINEL_ALLOW_SINGLE_INSTANCE_SQLITE === 'true';

  const errors: string[] = [];
  const warnings: string[] = [];

  let storageProvider: StorageProviderKind;
  if (rawProvider === 'sqlite' || rawProvider === 'postgres') {
    storageProvider = rawProvider;
  } else if (rawProvider) {
    storageProvider = isProd ? 'postgres' : 'sqlite';
    errors.push(
      `Unsupported SENTINEL_STORAGE_PROVIDER value "${rawProvider}". Supported values are "postgres" or "sqlite".`,
    );
  } else {
    storageProvider = isProd ? 'postgres' : 'sqlite';
  }

  const secretEval = evaluateSessionSecret(env);
  const pgInfo = resolvePostgresSettings(env);

  if (isProd) {
    if (secretEval.strength === 'missing') {
      errors.push(
        'SENTINEL_SESSION_SECRET is required in production (minimum 32-character cryptographically random secret).',
      );
    } else if (secretEval.strength === 'weak') {
      errors.push(
        'SENTINEL_SESSION_SECRET is too weak or uses a placeholder value. Provide at least 32 random characters.',
      );
    }

    if (!options?.explicitRepositoryOverride) {
      if (storageProvider === 'postgres' && !pgInfo.configured) {
        errors.push(
          'PostgreSQL storage is required in production, but neither DATABASE_URL nor Cloud SQL (CLOUD_SQL_CONNECTION_NAME + PGUSER + PGDATABASE) is configured. Sentinel will not silently fall back to SQLite in production.',
        );
      }

      if (storageProvider === 'sqlite') {
        if (!allowSingleInstanceSqliteInProd) {
          errors.push(
            'SENTINEL_STORAGE_PROVIDER=sqlite in production requires explicit SENTINEL_ALLOW_SINGLE_INSTANCE_SQLITE=true acknowledgment because local SQLite is not durable across Cloud Run redeployments or multi-instance scaling.',
          );
        } else {
          warnings.push(
            'Running SQLite in production via explicit single-instance opt-in. Do not scale beyond 1 instance and attach durable persistent storage if retention across restarts is required.',
          );
        }
      }
    }
  } else {
    if (secretEval.strength === 'missing') {
      warnings.push(
        'SENTINEL_SESSION_SECRET is unset in development; using local development fallback HMAC key.',
      );
    }
    if (storageProvider === 'postgres' && !pgInfo.configured && !options?.explicitRepositoryOverride) {
      errors.push(
        'SENTINEL_STORAGE_PROVIDER=postgres was explicitly selected, but no PostgreSQL connection configuration (DATABASE_URL or PGHOST/CLOUD_SQL_CONNECTION_NAME) is present.',
      );
    }
  }

  const geminiKey = env.GEMINI_API_KEY?.trim() || '';
  const geminiConfigured = Boolean(geminiKey && geminiKey !== 'MY_GEMINI_API_KEY');
  const githubTokenConfigured = Boolean(env.GITHUB_TOKEN?.trim());

  const governance: RuntimeGovernanceConfig = {
    maxActiveScansPerWorkspace: clampInt(env.SENTINEL_MAX_ACTIVE_SCANS_PER_WORKSPACE, 2, 1, 20),
    maxGlobalActiveScans: clampInt(env.SENTINEL_MAX_GLOBAL_ACTIVE_SCANS, 6, 1, 100),
    scanRateLimitMax: clampInt(env.SENTINEL_SCAN_RATE_LIMIT_MAX, 40, 1, 500),
    scanRateLimitWindowMs: clampInt(env.SENTINEL_SCAN_RATE_LIMIT_WINDOW_MS, 5 * 60 * 1000, 1_000, 3_600_000),
    geminiRateLimitMax: clampInt(env.SENTINEL_GEMINI_RATE_LIMIT_MAX, 15, 1, 200),
    geminiRateLimitWindowMs: clampInt(env.SENTINEL_GEMINI_RATE_LIMIT_WINDOW_MS, 5 * 60 * 1000, 1_000, 3_600_000),
  };

  return {
    ok: errors.length === 0,
    isProd,
    storageProvider,
    allowSingleInstanceSqliteInProd,
    sessionSecretConfigured: secretEval.configured,
    sessionSecretStrength: secretEval.strength,
    postgresConfigured: pgInfo.configured,
    postgresConnectionMode: pgInfo.mode,
    geminiConfigured,
    githubTokenConfigured,
    cloudRunService: env.K_SERVICE?.trim() || null,
    cloudRunRevision: env.K_REVISION?.trim() || null,
    governance,
    errors,
    warnings,
  };
}

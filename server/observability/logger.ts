export type LogLevel = 'info' | 'warn' | 'error';

const SENSITIVE_KEY_PATTERN =
  /secret|token|password|passwd|cookie|authorization|apikey|api_key|private_key|database_url|connectionstring|snippet|content|sourcecode|source_code|rawfile|x-sentinel-workspace/i;

const INLINE_SECRET_PATTERNS: RegExp[] = [
  /AKIA[0-9A-Z]{16}/g,
  /AIza[0-9A-Za-z_-]{20,}/g,
  /sk_(?:live|test)_[A-Za-z0-9]{16,}/g,
  /gh[pousr]_[A-Za-z0-9]{20,}/g,
  /github_pat_[A-Za-z0-9_]{22,}/g,
  /xox[baprs]-[A-Za-z0-9-]{10,}/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g,
  /Bearer\s+[A-Za-z0-9._~+/=-]{12,}/gi,
  /postgres(?:ql)?:\/\/[^:\s]+:[^@\s]+@/gi,
  /sentinel_ws=[A-Za-z0-9_%-]+/gi,
  /x-sentinel-workspace[=:\s]+[A-Za-z0-9_%-]+/gi,
];

export function redactLogString(value: string): string {
  let out = value;
  for (const pattern of INLINE_SECRET_PATTERNS) {
    out = out.replace(pattern, '[REDACTED]');
  }
  const activeSecrets = [
    process.env.SENTINEL_SESSION_SECRET,
    process.env.SENTINEL_LOCAL_SECRET,
    process.env.GEMINI_API_KEY,
    process.env.ANTHROPIC_API_KEY,
    process.env.GITHUB_TOKEN,
    process.env.PGPASSWORD,
    process.env.DATABASE_URL,
  ];
  for (const secret of activeSecrets) {
    const trimmed = secret?.trim();
    if (trimmed && trimmed.length >= 8 && trimmed !== 'MY_GEMINI_API_KEY') {
      out = out.split(trimmed).join('[REDACTED]');
    }
  }
  return out;
}

export function sanitizeLogFields(input: unknown, depth = 0): unknown {
  if (depth > 4) return '[TRUNCATED]';
  if (input === null || input === undefined) return input;
  if (typeof input === 'string') return redactLogString(input);
  if (typeof input === 'number' || typeof input === 'boolean') return input;
  if (input instanceof Error) {
    return {
      name: input.name,
      message: redactLogString(input.message),
    };
  }
  if (Array.isArray(input)) {
    return input.slice(0, 25).map((item) => sanitizeLogFields(item, depth + 1));
  }
  if (typeof input === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(input as Record<string, unknown>)) {
      if (SENSITIVE_KEY_PATTERN.test(key)) {
        out[key] = '[REDACTED]';
      } else {
        out[key] = sanitizeLogFields(val, depth + 1);
      }
    }
    return out;
  }
  return String(input);
}

export function emitStructuredLog(
  level: LogLevel,
  event: string,
  fields?: Record<string, unknown>,
): void {
  if (process.env.SENTINEL_LOG_SILENT === '1') return;

  const entry: Record<string, unknown> = {
    ts: new Date().toISOString(),
    level,
    service: 'sentinel',
    event,
  };

  if (process.env.K_REVISION) {
    entry.revision = process.env.K_REVISION;
  }

  if (fields) {
    const sanitized = sanitizeLogFields(fields) as Record<string, unknown>;
    Object.assign(entry, sanitized);
  }

  const line = JSON.stringify(entry);
  if (level === 'error') {
    console.error(line);
  } else if (level === 'warn') {
    console.warn(line);
  } else {
    console.log(line);
  }
}

export const logger = {
  info: (event: string, fields?: Record<string, unknown>) => emitStructuredLog('info', event, fields),
  warn: (event: string, fields?: Record<string, unknown>) => emitStructuredLog('warn', event, fields),
  error: (event: string, fields?: Record<string, unknown>) => emitStructuredLog('error', event, fields),
};

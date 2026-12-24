import crypto from 'crypto';
import type { NextFunction, Request, Response } from 'express';
import { logger } from '../observability/logger';
import { sentinelMetrics } from '../observability/metrics';
import type { ScanRepository } from '../storage/scanRepository';

export const WORKSPACE_COOKIE_NAME = 'sentinel_ws';
export const WORKSPACE_HEADER_NAME = 'x-sentinel-workspace';
export const WORKSPACE_RESPONSE_HEADER_NAME = 'X-Sentinel-Workspace-Token';
export const COOKIE_AUTH_RESPONSE_HEADER_NAME = 'X-Sentinel-Cookie-Auth';
export const CSRF_HEADER_NAME = 'x-sentinel-csrf';
export const CSRF_RESPONSE_HEADER_NAME = 'X-Sentinel-CSRF-Token';

const TOKEN_REGEX = /^[A-Za-z0-9_-]{32,128}$/;
const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export interface WorkspaceRequest extends Request {
  workspaceId?: string;
  workspaceToken?: string;
}

export function parseCookieHeader(header: string | undefined): Record<string, string> {
  const result: Record<string, string> = {};
  if (!header) return result;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    if (key && val) {
      try {
        result[key] = decodeURIComponent(val);
      } catch {
        result[key] = val;
      }
    }
  }
  return result;
}

function getEffectiveSessionSecret(): string {
  const secret = process.env.SENTINEL_SESSION_SECRET?.trim();
  if (secret && secret.length >= 16) {
    return secret;
  }
  // In production, runtimeConfig fails readiness if SENTINEL_SESSION_SECRET is missing/weak.
  // Local development uses a deterministic local-only key so dev sessions survive local restarts.
  return 'sentinel-local-dev-hmac-key-not-for-production';
}

/**
 * Derives a non-reversible lookup digest for opaque session tokens.
 */
export function hashWorkspaceToken(rawToken: string): string {
  const secret = process.env.SENTINEL_SESSION_SECRET?.trim();
  if (secret && secret.length >= 16) {
    return crypto.createHmac('sha256', secret).update(rawToken).digest('hex');
  }
  return crypto.createHash('sha256').update(`sentinel-ws-v1:${rawToken}`).digest('hex');
}

/**
 * Derives a deterministic, session-bound anti-CSRF token tied to the workspace ID.
 * Never persisted in URLs or localStorage; issued via GET /api/session and verified via X-Sentinel-CSRF.
 */
export function deriveCsrfToken(workspaceId: string): string {
  return crypto
    .createHmac('sha256', getEffectiveSessionSecret())
    .update(`sentinel-csrf-v1:${workspaceId}`)
    .digest('base64url');
}

export function verifyCsrfToken(workspaceId: string, providedToken: string | undefined): boolean {
  if (!providedToken || typeof providedToken !== 'string') return false;
  const expected = deriveCsrfToken(workspaceId);
  const a = Buffer.from(providedToken.trim(), 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function isHttpsRequest(req: Request): boolean {
  if (req.secure) return true;
  const proto = req.headers['x-forwarded-proto'];
  if (typeof proto === 'string' && proto.split(',')[0].trim().toLowerCase() === 'https') {
    return true;
  }
  const origin = req.headers.origin;
  if (typeof origin === 'string' && origin.trim().toLowerCase().startsWith('https://')) {
    return true;
  }
  const referer = req.headers.referer;
  if (typeof referer === 'string' && referer.trim().toLowerCase().startsWith('https://')) {
    return true;
  }
  return false;
}

export function buildWorkspaceSetCookieHeader(token: string, req: Request): string {
  const maxAgeSec = 30 * 24 * 60 * 60; // 30 days rolling window
  const parts = [
    `${WORKSPACE_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    `Max-Age=${maxAgeSec}`,
    'HttpOnly',
  ];

  if (isHttpsRequest(req)) {
    // AI Studio preview and HTTPS reverse-proxy iframes require Secure + SameSite=None + Partitioned
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }

  return parts.join('; ');
}

function appendSetCookie(res: Response, cookieHeader: string): void {
  const existing = res.getHeader('Set-Cookie');
  if (!existing) {
    res.setHeader('Set-Cookie', cookieHeader);
  } else if (Array.isArray(existing)) {
    res.setHeader('Set-Cookie', [...existing, cookieHeader]);
  } else {
    res.setHeader('Set-Cookie', [String(existing), cookieHeader]);
  }
}

function extractCookieWorkspaceToken(req: Request): string | null {
  const cookies = parseCookieHeader(req.headers.cookie);
  const rawToken = cookies[WORKSPACE_COOKIE_NAME];
  if (!rawToken || !TOKEN_REGEX.test(rawToken)) {
    return null;
  }
  return rawToken;
}

function extractHeaderWorkspaceToken(req: Request): string | null {
  const headerVal = req.headers[WORKSPACE_HEADER_NAME];
  const rawToken = (Array.isArray(headerVal) ? headerVal[0] : headerVal)?.trim();
  if (!rawToken || !TOKEN_REGEX.test(rawToken)) {
    return null;
  }
  return rawToken;
}

function extractRawWorkspaceToken(req: Request): string | null {
  return extractCookieWorkspaceToken(req) || extractHeaderWorkspaceToken(req);
}

/**
 * Resolves the caller's workspace ID from the HttpOnly cookie or in-memory workspace header without creating one.
 */
export async function resolveWorkspaceId(req: Request, repo: ScanRepository): Promise<string | null> {
  const rawToken = extractRawWorkspaceToken(req);
  if (!rawToken) return null;
  const digest = hashWorkspaceToken(rawToken);
  return repo.findWorkspaceByTokenHash(digest);
}

/**
 * Resolves the caller's workspace ID or issues a new cryptographically secure
 * anonymous workspace cookie (`sentinel_ws`) with 30-day rolling renewal.
 * Also attaches the derived anti-CSRF token and in-memory fallback workspace token headers
 * so iframe clients whose third-party cookies are blocked still authenticate cleanly.
 */
export async function ensureWorkspaceSession(
  req: Request,
  res: Response,
  repo: ScanRepository,
): Promise<string> {
  // A preceding rate-limit middleware may have bootstrapped this request's
  // workspace. Reuse that identity instead of issuing a second session.
  const attached = req as WorkspaceRequest;
  if (attached.workspaceId && attached.workspaceToken) {
    res.setHeader(CSRF_RESPONSE_HEADER_NAME, deriveCsrfToken(attached.workspaceId));
    res.setHeader(WORKSPACE_RESPONSE_HEADER_NAME, attached.workspaceToken);
    if (extractCookieWorkspaceToken(req)) {
      res.setHeader(COOKIE_AUTH_RESPONSE_HEADER_NAME, '1');
    }
    return attached.workspaceId;
  }

  const cookieToken = extractCookieWorkspaceToken(req);
  const existingRawToken = cookieToken || extractHeaderWorkspaceToken(req);
  if (existingRawToken) {
    const digest = hashWorkspaceToken(existingRawToken);
    const existingId = await repo.findWorkspaceByTokenHash(digest);
    if (existingId) {
      // Rolling renewal keeps active workspaces alive for 30 days
      appendSetCookie(res, buildWorkspaceSetCookieHeader(existingRawToken, req));
      res.setHeader(CSRF_RESPONSE_HEADER_NAME, deriveCsrfToken(existingId));
      res.setHeader(WORKSPACE_RESPONSE_HEADER_NAME, existingRawToken);
      if (cookieToken) {
        res.setHeader(COOKIE_AUTH_RESPONSE_HEADER_NAME, '1');
      }
      (req as WorkspaceRequest).workspaceId = existingId;
      (req as WorkspaceRequest).workspaceToken = existingRawToken;
      return existingId;
    }
  }

  const rawToken = crypto.randomBytes(32).toString('base64url');
  const digest = hashWorkspaceToken(rawToken);
  const workspaceId = await repo.getOrCreateWorkspaceByTokenHash(digest);
  appendSetCookie(res, buildWorkspaceSetCookieHeader(rawToken, req));
  res.setHeader(CSRF_RESPONSE_HEADER_NAME, deriveCsrfToken(workspaceId));
  res.setHeader(WORKSPACE_RESPONSE_HEADER_NAME, rawToken);
  (req as WorkspaceRequest).workspaceId = workspaceId;
  (req as WorkspaceRequest).workspaceToken = rawToken;
  return workspaceId;
}

function getAllowedOrigins(req: Request): Set<string> {
  const allowed = new Set<string>();
  const host = (req.headers['x-forwarded-host'] || req.headers.host || '')
    .toString()
    .split(',')[0]
    .trim()
    .toLowerCase();
  if (host) {
    allowed.add(`https://${host}`);
    allowed.add(`http://${host}`);
  }
  const envUrls = [process.env.APP_URL, process.env.SHARED_APP_URL];
  for (const candidate of envUrls) {
    const trimmed = candidate?.trim();
    if (!trimmed || trimmed === 'MY_APP_URL') continue;
    try {
      const parsed = new URL(trimmed);
      const origin = parsed.origin.toLowerCase();
      allowed.add(origin);
      // Allow paired dev/shared preview origin for the exact same deployment suffix
      if (parsed.protocol === 'https:' && parsed.hostname.startsWith('ais-dev-')) {
        allowed.add(`https://ais-pre-${parsed.hostname.slice('ais-dev-'.length).toLowerCase()}`);
      } else if (parsed.protocol === 'https:' && parsed.hostname.startsWith('ais-pre-')) {
        allowed.add(`https://ais-dev-${parsed.hostname.slice('ais-pre-'.length).toLowerCase()}`);
      }
    } catch {
      // Ignore malformed URL
    }
  }
  return allowed;
}

function extractHostnameFromHostHeader(rawHost: string): string | null {
  const first = rawHost.split(',')[0].trim().toLowerCase();
  if (!first || /\s|\/|\\|@/.test(first)) return null;
  if (first.startsWith('[')) {
    const endBracket = first.indexOf(']');
    if (endBracket === -1) return null;
    return first.slice(0, endBracket + 1);
  }
  const colonIdx = first.indexOf(':');
  return colonIdx === -1 ? first : first.slice(0, colonIdx);
}

function getAllowedHostnames(): Set<string> {
  const allowed = new Set<string>(['localhost', '127.0.0.1', '[::1]', '::1']);
  const envUrls = [process.env.APP_URL, process.env.SHARED_APP_URL];
  for (const candidate of envUrls) {
    const trimmed = candidate?.trim();
    if (!trimmed || trimmed === 'MY_APP_URL') continue;
    try {
      const parsed = new URL(trimmed);
      const host = parsed.hostname.toLowerCase();
      allowed.add(host);
      if (host.startsWith('ais-dev-')) {
        allowed.add(`ais-pre-${host.slice('ais-dev-'.length)}`);
      } else if (host.startsWith('ais-pre-')) {
        allowed.add(`ais-dev-${host.slice('ais-pre-'.length)}`);
      }
    } catch {
      // Ignore malformed URL
    }
  }
  const extraHosts = (process.env.SENTINEL_ALLOWED_HOSTS || '')
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  for (const host of extraHosts) {
    allowed.add(host);
  }
  return allowed;
}

/**
 * Localhost DNS-rebinding and Host-header spoofing guard.
 * Rejects API requests arriving with unexpected Host headers when Sentinel is operated locally.
 */
export function localHostHeaderGuard(req: Request, res: Response, next: NextFunction): void {
  if (process.env.SENTINEL_TRUST_ALL_HOSTS === 'true') {
    next();
    return;
  }
  if (!req.headers.host) {
    res.status(400).json({ error: 'Missing Host header.' });
    return;
  }
  const allowed = getAllowedHostnames();
  // X-Forwarded-Host is caller-controlled (a DNS-rebound page can set it), so it never replaces Host:
  // every value present must be allowed.
  for (const raw of [req.headers.host, req.headers['x-forwarded-host']]) {
    if (!raw) continue;
    const hostname = extractHostnameFromHostHeader(raw.toString());
    if (!hostname || !allowed.has(hostname)) {
      sentinelMetrics.recordOriginRejection();
      logger.warn('host_header_rejected', { method: req.method, path: req.path, host: hostname || 'malformed' });
      res.status(403).json({ error: 'Request Host header rejected by Sentinel local host policy.' });
      return;
    }
  }
  next();
}

/**
 * Same-origin CORS and Fetch Metadata guard for cookie-authenticated API endpoints.
 * Never sets wildcard Access-Control-Allow-Origin on authenticated routes.
 */
export function apiOriginAndCorsGuard(req: Request, res: Response, next: NextFunction): void {
  const originHeader = req.headers.origin;
  const allowedOrigins = getAllowedOrigins(req);

  if (typeof originHeader === 'string' && originHeader.trim().length > 0) {
    const normalizedOrigin = originHeader.trim().toLowerCase();
    if (!allowedOrigins.has(normalizedOrigin)) {
      sentinelMetrics.recordOriginRejection();
      logger.warn('origin_rejected', { method: req.method, path: req.path, origin: normalizedOrigin });
      res.status(403).json({ error: 'Cross-origin request rejected by Sentinel origin policy.' });
      return;
    }
    res.setHeader('Access-Control-Allow-Origin', originHeader.trim());
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader(
      'Access-Control-Expose-Headers',
      `${CSRF_RESPONSE_HEADER_NAME}, ${WORKSPACE_RESPONSE_HEADER_NAME}, ${COOKIE_AUTH_RESPONSE_HEADER_NAME}`,
    );
    res.setHeader('Vary', 'Origin');

    if (req.method === 'OPTIONS') {
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
      res.setHeader(
        'Access-Control-Allow-Headers',
        'Content-Type, X-Requested-With, X-Sentinel-CSRF, X-Sentinel-Workspace',
      );
      res.status(204).end();
      return;
    }
  }

  // Fetch Metadata defense-in-depth: block cross-site browser mutations unconditionally
  const fetchSite = (req.headers['sec-fetch-site'] || '').toString().trim().toLowerCase();
  if (MUTATING_METHODS.has(req.method) && fetchSite === 'cross-site') {
    sentinelMetrics.recordCsrfRejection();
    logger.warn('csrf_fetch_site_rejected', { method: req.method, path: req.path, fetchSite });
    res.status(403).json({
      error: 'Cross-site state-changing request rejected by Sentinel CSRF protection.',
    });
    return;
  }

  next();
}

/**
 * Layered CSRF guard for cookie-authenticated mutating requests (POST, PUT, PATCH, DELETE).
 * - Validates X-Sentinel-CSRF against the HMAC-derived workspace CSRF token whenever:
 *   1) A browser Origin or Fetch Metadata header is present on a cookie-authenticated mutation, OR
 *   2) An X-Sentinel-CSRF header is supplied by any caller (must be valid).
 * - Never mutates state on GET requests.
 */
export function createCsrfProtectionMiddleware(repo: ScanRepository) {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    if (!MUTATING_METHODS.has(req.method)) {
      next();
      return;
    }

    const rawToken = extractRawWorkspaceToken(req);
    const providedCsrf = req.headers[CSRF_HEADER_NAME];
    const csrfValue = Array.isArray(providedCsrf) ? providedCsrf[0] : providedCsrf;
    const isBrowserContext = Boolean(
      req.headers.origin || req.headers['sec-fetch-site'] || req.headers['sec-fetch-mode'],
    );

    if (!rawToken) {
      // Anonymous request without an established workspace cookie:
      // Protected routes (DELETE /api/scan/:id, explain) still require ownership (403),
      // while initial scan bootstrap establishes a new workspace session cleanly.
      if (csrfValue) {
        sentinelMetrics.recordCsrfRejection();
        res.status(403).json({ error: 'Invalid CSRF token for unauthenticated request.' });
        return;
      }
      next();
      return;
    }

    // Reject if caller provided a CSRF token or is in a browser context with a session cookie
    if (isBrowserContext || typeof csrfValue === 'string') {
      let workspaceId: string | null = null;
      try {
        workspaceId = await resolveWorkspaceId(req, repo);
      } catch {
        res.status(503).json({ error: 'Unable to verify workspace CSRF state.' });
        return;
      }

      if (!workspaceId) {
        // Stale/unrecognized cookie: let route handler handle (403 on protected routes or re-bootstrap)
        if (typeof csrfValue === 'string') {
          sentinelMetrics.recordCsrfRejection();
          res.status(403).json({ error: 'CSRF validation failed for expired workspace session.' });
          return;
        }
        next();
        return;
      }

      if (!verifyCsrfToken(workspaceId, csrfValue)) {
        sentinelMetrics.recordCsrfRejection();
        logger.warn('csrf_token_rejected', {
          method: req.method,
          path: req.path,
          hasToken: Boolean(csrfValue),
        });
        res.status(403).json({
          error: 'Missing or invalid CSRF token. Please reload Sentinel and retry.',
        });
        return;
      }

      (req as WorkspaceRequest).workspaceId = workspaceId;
    }

    next();
  };
}

/**
 * Sliding-window / shared-store rate limiter for expensive scan creation and AI routes.
 * Uses PostgreSQL shared rate_limit_buckets when backed by PostgresScanRepository,
 * falling back to bounded in-memory tracking in single-instance SQLite / dev deployments.
 */
export function createSlidingWindowRateLimiter(options: {
  windowMs: number;
  maxRequests: number;
  bucketPrefix?: string;
  repository?: ScanRepository;
  errorMessage?: (retryAfterSec: number) => string;
}) {
  const buckets = new Map<string, number[]>();
  const prefix = options.bucketPrefix || 'scan';

  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    let resolvedKey = (req as WorkspaceRequest).workspaceId;
    let bootstrappedWorkspace = false;
    if (!resolvedKey && options.repository) {
      try {
        resolvedKey = (await resolveWorkspaceId(req, options.repository)) || undefined;
        if (!resolvedKey) {
          // Establish the workspace before choosing the limiter bucket. Otherwise
          // request one is keyed by IP and requests two onward by workspace ID.
          resolvedKey = await ensureWorkspaceSession(req, res, options.repository);
          bootstrappedWorkspace = true;
        }
      } catch {
        // Fall back to IP key if storage is temporarily unavailable
      }
    }

    const clientAddress = req.ip || req.socket.remoteAddress || 'unknown';
    const identityKeys = new Set<string>();
    if (resolvedKey) {
      identityKeys.add(prefix + ':' + resolvedKey);
    } else {
      identityKeys.add(prefix + ':' + clientAddress);
    }
    if (bootstrappedWorkspace) {
      // A client that discards the newly issued session cookie must not evade
      // throttling by creating a fresh anonymous workspace on every request.
      identityKeys.add(prefix + ':bootstrap:' + clientAddress);
    }

    if (options.repository?.consumeRateLimitBucket) {
      try {
        for (const fullBucketKey of identityKeys) {
          const result = await options.repository.consumeRateLimitBucket(
            fullBucketKey,
            options.windowMs,
            options.maxRequests,
          );
          if (!result.allowed) {
            sentinelMetrics.recordRateLimitHit();
            logger.warn('rate_limit_exceeded', {
              bucketPrefix: prefix,
              retryAfterSec: result.retryAfterSec,
              sharedStore: true,
            });
            res.setHeader('Retry-After', String(result.retryAfterSec));
            res.status(429).json({
              error: options.errorMessage
                ? options.errorMessage(result.retryAfterSec)
                : 'Too many requests. Please wait ' + result.retryAfterSec + ' seconds before retrying.',
            });
            return;
          }
        }
        next();
        return;
      } catch {
        // Fall through to in-memory limiter if DB bucket query transiently fails
      }
    }

    const now = Date.now();
    const windowStart = now - options.windowMs;
    const bucketUpdates: Array<{ key: string; recent: number[] }> = [];
    for (const fullBucketKey of identityKeys) {
      const existing = buckets.get(fullBucketKey) || [];
      const recent = existing.filter((ts) => ts > windowStart);

      if (recent.length >= options.maxRequests) {
        const retryAfterSec = Math.max(1, Math.ceil((recent[0] + options.windowMs - now) / 1000));
        sentinelMetrics.recordRateLimitHit();
        logger.warn('rate_limit_exceeded', {
          bucketPrefix: prefix,
          retryAfterSec,
          sharedStore: false,
        });
        res.setHeader('Retry-After', String(retryAfterSec));
        res.status(429).json({
          error: options.errorMessage
            ? options.errorMessage(retryAfterSec)
            : `Too many scan requests. Please wait ${retryAfterSec} seconds before starting another analysis.`,
        });
        return;
      }
      bucketUpdates.push({ key: fullBucketKey, recent });
    }

    for (const update of bucketUpdates) {
      update.recent.push(now);
      buckets.set(update.key, update.recent);
    }

    // Prevent unbounded memory growth across many unique clients
    if (buckets.size > 2000) {
      for (const [k, timestamps] of buckets.entries()) {
        if (timestamps.length === 0 || timestamps[timestamps.length - 1] <= windowStart) {
          buckets.delete(k);
        }
      }
    }

    next();
  };
}

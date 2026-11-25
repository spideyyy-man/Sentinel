import crypto from 'crypto';
import type { NextFunction, Request, Response } from 'express';
import type { ScanRepository } from '../storage/scanRepository';

export const WORKSPACE_COOKIE_NAME = 'sentinel_ws';
const TOKEN_REGEX = /^[A-Za-z0-9_-]{32,128}$/;

export interface WorkspaceRequest extends Request {
  workspaceId?: string;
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

/**
 * Derives a non-reversible lookup digest for opaque session tokens.
 * Uses HMAC-SHA256 when SENTINEL_SESSION_SECRET is configured, or deterministic SHA-256
 * over 256-bit cryptographically random tokens so sessions survive local restarts without
 * writing secrets to disk.
 */
export function hashWorkspaceToken(rawToken: string): string {
  const secret = process.env.SENTINEL_SESSION_SECRET?.trim();
  if (secret && secret.length >= 16) {
    return crypto.createHmac('sha256', secret).update(rawToken).digest('hex');
  }
  return crypto.createHash('sha256').update(`sentinel-ws-v1:${rawToken}`).digest('hex');
}

function isHttpsRequest(req: Request): boolean {
  if (req.secure) return true;
  const proto = req.headers['x-forwarded-proto'];
  if (typeof proto === 'string') {
    return proto.split(',')[0].trim().toLowerCase() === 'https';
  }
  return false;
}

export function buildWorkspaceSetCookieHeader(token: string, req: Request): string {
  const maxAgeSec = 30 * 24 * 60 * 60; // 30 days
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

/**
 * Resolves the caller's workspace ID from the HttpOnly cookie without creating one.
 */
export function resolveWorkspaceId(req: Request, repo: ScanRepository): string | null {
  const cookies = parseCookieHeader(req.headers.cookie);
  const rawToken = cookies[WORKSPACE_COOKIE_NAME];
  if (!rawToken || !TOKEN_REGEX.test(rawToken)) {
    return null;
  }
  const digest = hashWorkspaceToken(rawToken);
  return repo.findWorkspaceByTokenHash(digest);
}

/**
 * Resolves the caller's workspace ID or issues a new cryptographically secure
 * anonymous workspace cookie (`sentinel_ws`). Never leaks tokens in URLs or JSON.
 */
export function ensureWorkspaceSession(req: Request, res: Response, repo: ScanRepository): string {
  const existingId = resolveWorkspaceId(req, repo);
  if (existingId) {
    (req as WorkspaceRequest).workspaceId = existingId;
    return existingId;
  }

  const rawToken = crypto.randomBytes(32).toString('base64url');
  const digest = hashWorkspaceToken(rawToken);
  const workspaceId = repo.getOrCreateWorkspaceByTokenHash(digest);
  appendSetCookie(res, buildWorkspaceSetCookieHeader(rawToken, req));
  (req as WorkspaceRequest).workspaceId = workspaceId;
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
  const appUrl = process.env.APP_URL?.trim();
  if (appUrl && appUrl !== 'MY_APP_URL') {
    try {
      const parsed = new URL(appUrl);
      allowed.add(parsed.origin.toLowerCase());
    } catch {
      // Ignore malformed APP_URL
    }
  }
  return allowed;
}

/**
 * Same-origin CORS and CSRF protection for cookie-authenticated API endpoints.
 * Never sets wildcard Access-Control-Allow-Origin on authenticated routes.
 */
export function apiOriginAndCorsGuard(req: Request, res: Response, next: NextFunction): void {
  const originHeader = req.headers.origin;
  const allowedOrigins = getAllowedOrigins(req);

  if (typeof originHeader === 'string' && originHeader.trim().length > 0) {
    const normalizedOrigin = originHeader.trim().toLowerCase();
    if (!allowedOrigins.has(normalizedOrigin)) {
      res.status(403).json({ error: 'Cross-origin request rejected by Sentinel origin policy.' });
      return;
    }
    res.setHeader('Access-Control-Allow-Origin', originHeader.trim());
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Vary', 'Origin');

    if (req.method === 'OPTIONS') {
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Requested-With');
      res.status(204).end();
      return;
    }
  }

  next();
}

/**
 * Lightweight sliding-window rate limiter for expensive scan creation routes.
 */
export function createSlidingWindowRateLimiter(options: {
  windowMs: number;
  maxRequests: number;
}) {
  const buckets = new Map<string, number[]>();

  return (req: Request, res: Response, next: NextFunction): void => {
    const now = Date.now();
    const windowStart = now - options.windowMs;
    const key =
      (req as WorkspaceRequest).workspaceId ||
      req.ip ||
      req.socket.remoteAddress ||
      'unknown';

    const existing = buckets.get(key) || [];
    const recent = existing.filter((ts) => ts > windowStart);

    if (recent.length >= options.maxRequests) {
      const retryAfterSec = Math.max(1, Math.ceil((recent[0] + options.windowMs - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      res.status(429).json({
        error: `Too many scan requests. Please wait ${retryAfterSec} seconds before starting another analysis.`,
      });
      return;
    }

    recent.push(now);
    buckets.set(key, recent);

    // Prevent unbounded memory growth across many unique IPs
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

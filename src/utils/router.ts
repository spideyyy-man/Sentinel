import { ALL_PERSPECTIVES } from '../../shared/taxonomy';
import type { ThreatPerspectiveId } from '../../shared/types';

export const SCAN_ID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const FINDING_ID_REGEX = /^SNT-\d{4}$/;
const VALID_PERSPECTIVES = new Set<string>(ALL_PERSPECTIVES);

export type SentinelRoute =
  | { kind: 'home' }
  | { kind: 'scanning'; scanId: string }
  | { kind: 'overview'; scanId: string }
  | { kind: 'findings'; scanId: string }
  | { kind: 'classification'; scanId: string; perspectiveId: ThreatPerspectiveId }
  | {
      kind: 'finding';
      scanId: string;
      findingId: string;
      fromPerspective?: ThreatPerspectiveId;
      fromView?: 'findings' | 'overview';
    }
  | { kind: 'not_found'; path: string; reason: string };

export function isValidScanId(id: string | undefined): id is string {
  return typeof id === 'string' && SCAN_ID_REGEX.test(id);
}

export function isValidPerspectiveId(id: string | undefined): id is ThreatPerspectiveId {
  return typeof id === 'string' && VALID_PERSPECTIVES.has(id);
}

export function isValidFindingId(id: string | undefined): id is string {
  return typeof id === 'string' && FINDING_ID_REGEX.test(id);
}

/**
 * Pure URL parser with strict route-parameter validation.
 * Supports:
 *   /
 *   /scan/:scanId
 *   /scan/:scanId/overview
 *   /scan/:scanId/perspective/:perspectiveId
 *   /scan/:scanId/finding/:findingId[?from=:perspectiveId]
 */
export function parseRoute(pathname: string, search = ''): SentinelRoute {
  const normalized = pathname.replace(/\/+$/, '') || '/';

  if (normalized === '/') {
    return { kind: 'home' };
  }

  const segments = normalized.split('/').filter(Boolean);

  if (segments[0] === 'scan' && segments.length >= 2) {
    const scanId = segments[1];
    if (!isValidScanId(scanId)) {
      return {
        kind: 'not_found',
        path: normalized,
        reason: 'The scan identifier in this URL is not a valid Sentinel scan UUID.',
      };
    }

    if (segments.length === 2) {
      return { kind: 'scanning', scanId };
    }

    if (segments.length === 3 && segments[2] === 'overview') {
      return { kind: 'overview', scanId };
    }

    if (segments.length === 3 && segments[2] === 'findings') {
      return { kind: 'findings', scanId };
    }

    if (segments.length === 4 && segments[2] === 'perspective') {
      const perspectiveId = segments[3];
      if (!isValidPerspectiveId(perspectiveId)) {
        return {
          kind: 'not_found',
          path: normalized,
          reason: `Unknown threat perspective "${perspectiveId}".`,
        };
      }
      return { kind: 'classification', scanId, perspectiveId };
    }

    if (segments.length === 4 && segments[2] === 'finding') {
      const findingId = segments[3];
      if (!isValidFindingId(findingId)) {
        return {
          kind: 'not_found',
          path: normalized,
          reason: `Invalid finding identifier "${findingId}". Expected format SNT-0001.`,
        };
      }
      let fromPerspective: ThreatPerspectiveId | undefined;
      let fromView: 'findings' | 'overview' | undefined;
      if (search) {
        const params = new URLSearchParams(search);
        const rawFrom = params.get('from') || undefined;
        if (rawFrom === 'findings' || rawFrom === 'overview') {
          fromView = rawFrom;
        } else if (isValidPerspectiveId(rawFrom)) {
          fromPerspective = rawFrom;
        }
      }
      return fromView
        ? { kind: 'finding', scanId, findingId, fromPerspective, fromView }
        : { kind: 'finding', scanId, findingId, fromPerspective };
    }
  }

  return {
    kind: 'not_found',
    path: normalized,
    reason: 'This URL does not match any Sentinel analysis screen.',
  };
}

export function buildHomeUrl(): string {
  return '/';
}

export function buildScanProgressUrl(scanId: string): string {
  return `/scan/${encodeURIComponent(scanId)}`;
}

export function buildOverviewUrl(scanId: string): string {
  return `/scan/${encodeURIComponent(scanId)}/overview`;
}

export function buildFindingsUrl(scanId: string): string {
  return `/scan/${encodeURIComponent(scanId)}/findings`;
}

export function buildClassificationUrl(scanId: string, perspectiveId: ThreatPerspectiveId): string {
  return `/scan/${encodeURIComponent(scanId)}/perspective/${encodeURIComponent(perspectiveId)}`;
}

export function buildFindingUrl(
  scanId: string,
  findingId: string,
  from?: ThreatPerspectiveId | 'findings' | 'overview' | null,
): string {
  const base = `/scan/${encodeURIComponent(scanId)}/finding/${encodeURIComponent(findingId)}`;
  if (from === 'findings' || from === 'overview') {
    return `${base}?from=${from}`;
  }
  if (from && isValidPerspectiveId(from)) {
    return `${base}?from=${encodeURIComponent(from)}`;
  }
  return base;
}

export function navigateHistory(url: string, options?: { replace?: boolean }): void {
  if (typeof window === 'undefined') return;
  const current = `${window.location.pathname}${window.location.search}`;
  if (current === url) return;
  if (options?.replace) {
    window.history.replaceState(null, '', url);
  } else {
    window.history.pushState(null, '', url);
  }
}

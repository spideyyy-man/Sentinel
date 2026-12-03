import { lazy, Suspense, useCallback, useEffect, useRef, useState } from 'react';
import type {
  Finding,
  LanguageSelectionMode,
  RemediationPlan,
  RemediationVerificationResult,
  SampleProjectMetadata,
  ScanLiveTelemetry,
  ScanMode,
  ScanResult,
  ScanStageState,
  ScanStatus,
  ScanSummaryItem,
  ThreatPerspectiveId,
} from '../shared/types';
import { HomeIntakeScreen, type IntakeSubmission } from './components/HomeIntakeScreen';
import { RouteRecoveryScreen, type RecoveryKind } from './components/RouteRecoveryScreen';
import { ScanningOverlay } from './components/ScanningOverlay';
import { TopBar, type ActiveScreen } from './components/TopBar';
import type {
  CameraControlSignal,
  ProjectedThreatAnchor,
  SceneMode,
  ShowcaseRect,
} from './three/SentinelSceneCanvas';
import { shouldSuspendWebGL } from './three/sceneLifecycle';
import { parseVisualQuality, type VisualQuality } from './three/adaptiveResolution';
import {
  DEFAULT_FINDING_FILTERS,
  type FindingFilterState,
} from './utils/findingFilters';
import { downloadHtmlReport, downloadJsonReport } from './utils/reportExport';
import { FindingReviewPanel, ScanManagementPanel } from './components/ScanManagementPanel';
import type { ReviewState, compareScanFindings } from '../shared/findingReview';
import {
  buildClassificationUrl,
  buildFindingsUrl,
  buildFindingUrl,
  buildHomeUrl,
  buildOverviewUrl,
  buildScanProgressUrl,
  navigateHistory,
  parseRoute,
  type SentinelRoute,
} from './utils/router';

const ClassificationDetailScreen = lazy(() => import('./components/ClassificationDetailScreen').then(m => ({ default: m.ClassificationDetailScreen })));
const FindingDetailScreen = lazy(() => import('./components/FindingDetailScreen').then(m => ({ default: m.FindingDetailScreen })));
const FindingRegistryScreen = lazy(() => import('./components/FindingRegistryScreen').then(m => ({ default: m.FindingRegistryScreen })));
const SecurityOverviewScreen = lazy(() => import('./components/SecurityOverviewScreen').then(m => ({ default: m.SecurityOverviewScreen })));
const LocalStatusPrivacyModal = lazy(() => import('./components/LocalStatusPrivacyModal').then(m => ({ default: m.LocalStatusPrivacyModal })));
const SentinelSceneCanvas = lazy(() => import('./three/SentinelSceneCanvas').then(m => ({ default: m.SentinelSceneCanvas })));

const DEFAULT_STAGES: ScanStageState[] = [
  { id: 'ingestion', label: 'Project ingestion', status: 'running', detail: 'Validating archive structure and file boundaries' },
  { id: 'technology_detection', label: 'Technology detection', status: 'pending', detail: 'Identifying frameworks, languages, and databases' },
  { id: 'structure_analysis', label: 'Application structure analysis', status: 'pending', detail: 'Mapping routes, middleware, auth, and file sinks' },
  { id: 'frontend_analysis', label: 'Frontend analysis', status: 'pending', detail: 'Checking DOM sinks, token storage, and client config' },
  { id: 'backend_analysis', label: 'Backend analysis', status: 'pending', detail: 'Running AST rules and source-to-sink taint tracing' },
  { id: 'dependency_config', label: 'Dependency & configuration analysis', status: 'pending', detail: 'Checking secrets, container config, and OSV advisories' },
  { id: 'threat_classification', label: 'Threat classification', status: 'pending', detail: 'Correlating unique findings across 6 threat perspectives' },
  { id: 'report_generation', label: 'Report generation', status: 'pending', detail: 'Assembling evidence registry and coverage boundaries' },
];

interface ScanApiPayload {
  scanId: string;
  projectName?: string;
  mode?: ScanMode;
  status: ScanStatus;
  stages?: ScanStageState[];
  telemetry?: ScanLiveTelemetry;
  result?: ScanResult;
  error?: string;
}

interface RecoveryState {
  kind: RecoveryKind;
  title: string;
  message: string;
  detail?: string;
  stages?: ScanStageState[];
  retryable?: boolean;
}

export default function App() {
  const [visualQuality, setVisualQuality] = useState<VisualQuality>(() => {
    try { return parseVisualQuality(localStorage.getItem('sentinel-visual-quality')); }
    catch { return 'balanced'; }
  });
  useEffect(() => {
    try { localStorage.setItem('sentinel-visual-quality', visualQuality); } catch { /* optional preference */ }
  }, [visualQuality]);
  const [route, setRoute] = useState<SentinelRoute>(() =>
    parseRoute(window.location.pathname, window.location.search),
  );
  const [isTransitioning, setIsTransitioning] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [intakeError, setIntakeError] = useState<string | null>(null);
  const [recentScans, setRecentScans] = useState<ScanSummaryItem[]>([]);
  const [sampleProjects, setSampleProjects] = useState<SampleProjectMetadata[]>([]);
  const [samplesLoading, setSamplesLoading] = useState(true);
  const [samplesError, setSamplesError] = useState<string | null>(null);

  const [activeScanMeta, setActiveScanMeta] = useState<{
    scanId: string;
    projectName: string;
    mode: ScanMode;
    languageMode?: LanguageSelectionMode;
  } | null>(null);
  const [scanStages, setScanStages] = useState<ScanStageState[]>(DEFAULT_STAGES);
  const [scanTelemetry, setScanTelemetry] = useState<ScanLiveTelemetry | null>(null);
  const [scanStatus, setScanStatus] = useState<ScanStatus>('running');
  const [scanStartedAtMs, setScanStartedAtMs] = useState<number | undefined>(undefined);
  const [isCancelling, setIsCancelling] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);

  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [findingFilters, setFindingFilters] = useState<FindingFilterState>(DEFAULT_FINDING_FILTERS);
  const [recoveryState, setRecoveryState] = useState<RecoveryState | null>(null);
  const [reloadNonce, setReloadNonce] = useState(0);

  const [hoveredPerspective, setHoveredPerspective] = useState<ThreatPerspectiveId | null>(null);
  const [projectedAnchors, setProjectedAnchors] = useState<ProjectedThreatAnchor[]>([]);
  const [classificationRect, setClassificationRect] = useState<ShowcaseRect | null>(null);
  const [focusedSubcategoryIndex, setFocusedSubcategoryIndex] = useState<number | null>(null);
  const [cameraControl, setCameraControl] = useState<CameraControlSignal | null>(null);
  const [localStatusOpen, setLocalStatusOpen] = useState(false);

  const eventSourceRef = useRef<EventSource | null>(null);
  const pollTimerRef = useRef<number | null>(null);
  const activeStreamScanIdRef = useRef<string | null>(null);
  const transitionTimerRef = useRef<number | null>(null);
  const autostartTriggeredRef = useRef(false);
  const csrfTokenRef = useRef<string | null>(null);
  const lastFilterScanIdRef = useRef<string | null>(null);
  // Held strictly in JS/React memory (never localStorage/sessionStorage) as fallback when iframe 3P cookies are blocked
  const workspaceTokenRef = useRef<string | null>(null);

  // Reset finding registry filters only when switching to a genuinely different scan
  useEffect(() => {
    if (scanResult?.scanId && lastFilterScanIdRef.current !== scanResult.scanId) {
      lastFilterScanIdRef.current = scanResult.scanId;
      setFindingFilters(DEFAULT_FINDING_FILTERS);
    }
  }, [scanResult?.scanId]);

  const cleanupStreams = useCallback(() => {
    activeStreamScanIdRef.current = null;
    if (eventSourceRef.current) {
      eventSourceRef.current.close();
      eventSourceRef.current = null;
    }
    if (pollTimerRef.current) {
      window.clearTimeout(pollTimerRef.current);
      pollTimerRef.current = null;
    }
    if (transitionTimerRef.current) {
      window.clearTimeout(transitionTimerRef.current);
      transitionTimerRef.current = null;
    }
  }, []);

  const navigateTo = useCallback((url: string, options?: { replace?: boolean }) => {
    navigateHistory(url, options);
    const parsed = parseRoute(
      new URL(url, window.location.origin).pathname,
      new URL(url, window.location.origin).search,
    );
    setRoute(parsed);
  }, []);

  const syncSessionTokensFromResponse = useCallback((resp: Response) => {
    const csrfHeader = resp.headers.get('x-sentinel-csrf-token');
    if (csrfHeader && csrfHeader.trim()) {
      csrfTokenRef.current = csrfHeader.trim();
    }
    const wsHeader = resp.headers.get('x-sentinel-workspace-token');
    if (wsHeader && wsHeader.trim()) {
      workspaceTokenRef.current = wsHeader.trim();
    }
  }, []);

  const buildApiHeaders = useCallback((extra?: Record<string, string>) => {
    const headers: Record<string, string> = { ...(extra || {}) };
    if (workspaceTokenRef.current) {
      headers['X-Sentinel-Workspace'] = workspaceTokenRef.current;
    }
    return headers;
  }, []);

  const refreshRecentScans = useCallback(async (forceFresh = false) => {
    try {
      const headers: Record<string, string> = {};
      if (!forceFresh && workspaceTokenRef.current) {
        headers['X-Sentinel-Workspace'] = workspaceTokenRef.current;
      }
      const resp = await fetch('/api/session', {
        headers,
        credentials: 'same-origin',
      });
      syncSessionTokensFromResponse(resp);
      if (resp.ok) {
        const data = (await resp.json()) as {
          recentScans?: ScanSummaryItem[];
          csrfToken?: string;
          workspaceToken?: string;
        };
        if (typeof data.csrfToken === 'string' && data.csrfToken.trim()) {
          csrfTokenRef.current = data.csrfToken.trim();
        }
        if (typeof data.workspaceToken === 'string' && data.workspaceToken.trim()) {
          workspaceTokenRef.current = data.workspaceToken.trim();
        }
        if (Array.isArray(data.recentScans)) {
          setRecentScans(data.recentScans);
        }
      }
    } catch {
      // Non-fatal: session will be created on first scan submission
    }
  }, [syncSessionTokensFromResponse]);

  const buildMutatingHeaders = useCallback(async (extra?: Record<string, string>) => {
    if (!csrfTokenRef.current || !workspaceTokenRef.current) {
      await refreshRecentScans();
    }
    const headers = buildApiHeaders(extra);
    if (csrfTokenRef.current) {
      headers['X-Sentinel-CSRF'] = csrfTokenRef.current;
    }
    return headers;
  }, [buildApiHeaders, refreshRecentScans]);

  // Initialize anonymous workspace cookie, recent scans, and built-in sample library on boot
  useEffect(() => {
    refreshRecentScans();
    let cancelled = false;
    (async () => {
      try {
        const resp = await fetch('/api/samples', { credentials: 'same-origin' });
        const data = (await resp.json().catch(() => ({}))) as {
          samples?: SampleProjectMetadata[];
          error?: string;
        };
        if (cancelled) return;
        if (!resp.ok || !Array.isArray(data.samples)) {
          setSamplesError(data.error || 'Unable to load built-in sample project library.');
        } else {
          setSampleProjects(data.samples);
          setSamplesError(null);
        }
      } catch {
        if (!cancelled) {
          setSamplesError('Could not connect to Sentinel backend to load sample projects.');
        }
      } finally {
        if (!cancelled) setSamplesLoading(false);
      }
    })();
    return () => {
      cancelled = true;
      cleanupStreams();
    };
  }, [cleanupStreams, refreshRecentScans]);

  // Synchronize Browser Back / Forward navigation via popstate
  useEffect(() => {
    const onPopState = () => {
      setHoveredPerspective(null);
      setFocusedSubcategoryIndex(null);
      setIsTransitioning(false);
      setRoute(parseRoute(window.location.pathname, window.location.search));
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const completeScanWithTransition = useCallback(
    (result: ScanResult, options?: { skipTransition?: boolean; preserveSubRoute?: boolean }) => {
      setScanResult(result);
      setScanStatus(result.status);
      setScanError(null);
      setIsCancelling(false);
      setRecoveryState(null);
      refreshRecentScans();

      const targetOverview = buildOverviewUrl(result.scanId);
      const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      if (transitionTimerRef.current) {
        window.clearTimeout(transitionTimerRef.current);
        transitionTimerRef.current = null;
      }

      if (options?.skipTransition || reducedMotion) {
        setIsTransitioning(false);
        if (!options?.preserveSubRoute) {
          navigateTo(targetOverview, { replace: true });
        }
        return;
      }

      // Brief, purposeful 650ms 3D camera transition after genuine backend completion
      setIsTransitioning(true);
      transitionTimerRef.current = window.setTimeout(() => {
        transitionTimerRef.current = null;
        setIsTransitioning(false);
        if (!options?.preserveSubRoute) {
          navigateTo(targetOverview, { replace: true });
        }
      }, 650);
    },
    [navigateTo, refreshRecentScans],
  );

  const handleSkipTransition = useCallback(() => {
    if (transitionTimerRef.current) {
      window.clearTimeout(transitionTimerRef.current);
      transitionTimerRef.current = null;
    }
    setIsTransitioning(false);
    const id = scanResult?.scanId || activeScanMeta?.scanId;
    if (id) {
      navigateTo(buildOverviewUrl(id), { replace: true });
    }
  }, [activeScanMeta?.scanId, navigateTo, scanResult?.scanId]);

  const pollScanUntilTerminal = useCallback(
    (scanId: string, preserveSubRoute = false, immediate = false) => {
      activeStreamScanIdRef.current = scanId;
      let attempts = 0;
      const poll = async () => {
        attempts += 1;
        try {
          const resp = await fetch(`/api/scan/${encodeURIComponent(scanId)}`, {
            headers: buildApiHeaders(),
            credentials: 'same-origin',
          });
          if (!resp.ok) {
            activeStreamScanIdRef.current = null;
            setScanStatus('failed');
            setScanError('Lost connection to the Sentinel analysis session. Please retry.');
            return;
          }
          const data = (await resp.json()) as ScanApiPayload;
          if (data.stages) setScanStages(data.stages);
          if (data.telemetry) setScanTelemetry(data.telemetry);
          setScanStatus(data.status);

          if ((data.status === 'completed' || data.status === 'partial') && data.result) {
            activeStreamScanIdRef.current = null;
            completeScanWithTransition(data.result, { preserveSubRoute });
            return;
          }
          if (data.status === 'cancelled') {
            activeStreamScanIdRef.current = null;
            setIsCancelling(false);
            setScanStatus('cancelled');
            setScanError(data.error || 'Scan cancelled by user.');
            refreshRecentScans();
            return;
          }
          if (data.status === 'failed' || data.status === 'interrupted') {
            activeStreamScanIdRef.current = null;
            setIsCancelling(false);
            setScanStatus(data.status);
            setScanError(data.error || 'Security analysis did not complete.');
            return;
          }
          if (attempts < 160) {
            pollTimerRef.current = window.setTimeout(poll, immediate ? 300 : 600);
          } else {
            activeStreamScanIdRef.current = null;
            setScanStatus('failed');
            setScanError('Scan status polling timed out. Refresh to check saved results.');
          }
        } catch {
          if (attempts < 8) {
            pollTimerRef.current = window.setTimeout(poll, 1200);
          } else {
            activeStreamScanIdRef.current = null;
            setScanStatus('failed');
            setScanError('Network error while checking analysis progress. Please retry.');
          }
        }
      };
      pollTimerRef.current = window.setTimeout(poll, immediate ? 120 : 350);
    },
    [buildApiHeaders, completeScanWithTransition, refreshRecentScans],
  );

  const connectScanStream = useCallback(
    (scanId: string, preserveSubRoute = false, preferPolling = false) => {
      cleanupStreams();
      activeStreamScanIdRef.current = scanId;

      if (preferPolling) {
        pollScanUntilTerminal(scanId, preserveSubRoute, true);
        return;
      }

      const es = new EventSource(`/api/scan/${encodeURIComponent(scanId)}/events`);
      eventSourceRef.current = es;

      es.onmessage = (event) => {
        try {
          const payload = JSON.parse(event.data) as {
            type: 'stage' | 'complete' | 'error' | 'cancelled';
            stages?: ScanStageState[];
            telemetry?: ScanLiveTelemetry;
            result?: ScanResult;
            error?: string;
          };
          if (payload.stages) {
            setScanStages(payload.stages);
          }
          if (payload.telemetry) {
            setScanTelemetry(payload.telemetry);
          }
          if (payload.type === 'complete' && payload.result) {
            es.close();
            eventSourceRef.current = null;
            activeStreamScanIdRef.current = null;
            completeScanWithTransition(payload.result, { preserveSubRoute });
          } else if (payload.type === 'cancelled') {
            es.close();
            eventSourceRef.current = null;
            activeStreamScanIdRef.current = null;
            setIsCancelling(false);
            setScanStatus('cancelled');
            setScanError(payload.error || 'Scan cancelled by user.');
            refreshRecentScans();
          } else if (payload.type === 'error') {
            es.close();
            eventSourceRef.current = null;
            activeStreamScanIdRef.current = null;
            setIsCancelling(false);
            setScanStatus('failed');
            setScanError(payload.error || 'Security analysis failed unexpectedly.');
          }
        } catch {
          // Ignore malformed keepalive frames
        }
      };

      es.onerror = () => {
        es.close();
        eventSourceRef.current = null;
        // Seamless automatic polling fallback if SSE disconnects mid-scan or cookies are blocked
        pollScanUntilTerminal(scanId, preserveSubRoute, true);
      };
    },
    [cleanupStreams, completeScanWithTransition, pollScanUntilTerminal, refreshRecentScans],
  );

  // Hydrate persisted scan automatically when opening deep links, refreshing, or navigating history
  useEffect(() => {
    if (route.kind === 'home' || route.kind === 'not_found') {
      setRecoveryState(null);
      return;
    }

    const { scanId } = route;

    // Already hydrated in memory for this exact scanId
    if (scanResult && scanResult.scanId === scanId) {
      setRecoveryState(null);
      if (route.kind === 'scanning' && !isTransitioning) {
        navigateTo(buildOverviewUrl(scanId), { replace: true });
      }
      return;
    }

    // Active live scan already streaming or polling in place
    if (
      route.kind === 'scanning' &&
      activeScanMeta?.scanId === scanId &&
      (activeStreamScanIdRef.current === scanId ||
        eventSourceRef.current ||
        pollTimerRef.current !== null ||
        scanStatus === 'cancelled' ||
        scanStatus === 'failed')
    ) {
      return;
    }

    let cancelled = false;
    setRecoveryState({
      kind: 'loading',
      title: 'Loading persisted scan session',
      message: 'Retrieving scan findings, threat mappings, and coverage metrics from Sentinel storage.',
      detail: `Scan ID: ${scanId}`,
    });

    (async () => {
      try {
        const resp = await fetch(`/api/scan/${encodeURIComponent(scanId)}`, {
          headers: buildApiHeaders(),
          credentials: 'same-origin',
        });
        if (cancelled) return;

        if (resp.status === 404) {
          setScanResult(null);
          setRecoveryState({
            kind: 'missing_scan',
            title: 'Scan session not found or expired',
            message:
              'This scan record is no longer stored in Sentinel or the retention window has elapsed.',
            detail: `Scan ID: ${scanId}`,
          });
          return;
        }

        if (resp.status === 403) {
          setScanResult(null);
          setRecoveryState({
            kind: 'access_denied',
            title: 'Scan belongs to another workspace session',
            message:
              'Sentinel isolates scan results per workspace session so uploaded source evidence is not exposed across browsers or sessions.',
            detail: `Scan ID: ${scanId}`,
          });
          return;
        }

        if (!resp.ok) {
          const errBody = (await resp.json().catch(() => ({}))) as { error?: string };
          setRecoveryState({
            kind: 'error',
            title: 'Could not retrieve scan session',
            message: errBody.error || 'Sentinel storage returned an unexpected response.',
            detail: `HTTP ${resp.status}`,
            retryable: true,
          });
          return;
        }

        const data = (await resp.json()) as ScanApiPayload;
        if (cancelled) return;

        if (
          data.status === 'queued' ||
          data.status === 'initializing' ||
          data.status === 'running' ||
          data.status === 'cancelling'
        ) {
          setActiveScanMeta({
            scanId: data.scanId,
            projectName: data.projectName || 'Active Analysis',
            mode: data.mode || 'fullstack',
          });
          setScanStages(data.stages && data.stages.length > 0 ? data.stages : DEFAULT_STAGES);
          setScanTelemetry(data.telemetry || null);
          setScanStatus(data.status);
          setScanStartedAtMs(Date.now());
          setScanError(null);
          setRecoveryState(null);
          connectScanStream(data.scanId, route.kind !== 'scanning');
          return;
        }

        if ((data.status === 'interrupted' || data.status === 'failed' || data.status === 'cancelled') && !data.result) {
          setScanResult(null);
          setRecoveryState({
            kind: 'interrupted',
            title:
              data.status === 'cancelled'
                ? 'Scan cancelled before completion'
                : data.status === 'interrupted'
                  ? 'Analysis interrupted before completion'
                  : 'Security analysis failed',
            message:
              data.error ||
              'This scan did not finish cleanly and is never reported as completed.',
            detail: `Project: ${data.projectName || 'Unknown'} · Scan ID: ${scanId}`,
            stages: data.stages,
          });
          return;
        }

        if (data.result) {
          setScanResult(data.result);
          setRecoveryState(null);
          if (route.kind === 'scanning') {
            navigateTo(buildOverviewUrl(data.result.scanId), { replace: true });
          }
        } else {
          setRecoveryState({
            kind: 'interrupted',
            title: 'Scan result unavailable',
            message: 'No completed security report was recorded for this scan session.',
            detail: `Scan ID: ${scanId}`,
          });
        }
      } catch {
        if (cancelled) return;
        setRecoveryState({
          kind: 'error',
          title: 'Network error loading scan',
          message: 'Could not reach the Sentinel backend to restore this scan.',
          retryable: true,
        });
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [
    activeScanMeta?.scanId,
    buildApiHeaders,
    connectScanStream,
    isTransitioning,
    navigateTo,
    reloadNonce,
    route,
    scanResult,
    scanStatus,
  ]);

  const executeIntakeRequest = useCallback(
    async (
      submission: IntakeSubmission,
      mutatingHeaders: Record<string, string>,
      signal: AbortSignal,
    ): Promise<Response> => {
      if (submission.type === 'sample' && submission.sampleId) {
        return fetch('/api/scan/sample', {
          method: 'POST',
          headers: { ...mutatingHeaders, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            sampleId: submission.sampleId,
            mode: submission.mode,
            languageMode: submission.languageMode,
          }),
          credentials: 'same-origin',
          signal,
        });
      }
      if (submission.type === 'zip' && submission.zipFile) {
        const formData = new FormData();
        formData.append('archive', submission.zipFile);
        formData.append('mode', submission.mode);
        formData.append('languageMode', submission.languageMode);
        return fetch('/api/scan/zip', {
          method: 'POST',
          headers: mutatingHeaders,
          body: formData,
          credentials: 'same-origin',
          signal,
        });
      }
      if (submission.type === 'folder' && submission.folderFiles) {
        const formData = new FormData();
        formData.append('projectName', submission.folderName || 'local-folder');
        formData.append('mode', submission.mode);
        formData.append('languageMode', submission.languageMode);
        formData.append(
          'paths',
          JSON.stringify(submission.folderFiles.map((item) => item.path)),
        );
        if (submission.folderMeta) {
          formData.append('clientMeta', JSON.stringify(submission.folderMeta));
        }
        for (const item of submission.folderFiles) {
          formData.append('files', item.file, item.path);
        }
        return fetch('/api/scan/files', {
          method: 'POST',
          headers: mutatingHeaders,
          body: formData,
          credentials: 'same-origin',
          signal,
        });
      }
      if (submission.type === 'github' && submission.githubUrl) {
        return fetch('/api/scan/github', {
          method: 'POST',
          headers: { ...mutatingHeaders, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            repoUrl: submission.githubUrl,
            mode: submission.mode,
            languageMode: submission.languageMode,
          }),
          credentials: 'same-origin',
          signal,
        });
      }
      return fetch('/api/scan/fixture', {
        method: 'POST',
        headers: { ...mutatingHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mode: submission.mode,
          languageMode: submission.languageMode,
        }),
        credentials: 'same-origin',
        signal,
      });
    },
    [],
  );

  const handleIntakeSubmit = useCallback(
    async (submission: IntakeSubmission) => {
      setIsSubmitting(true);
      setIntakeError(null);
      setScanError(null);
      setRecoveryState(null);
      setIsCancelling(false);

      try {
        let mutatingHeaders = await buildMutatingHeaders();
        const controller = new AbortController();
        const timeoutId = window.setTimeout(() => controller.abort(), 60_000);
        let resp: Response;
        try {
          resp = await executeIntakeRequest(submission, mutatingHeaders, controller.signal);
          syncSessionTokensFromResponse(resp);

          // Automatic one-time recovery if the workspace session expired (e.g., server restart or rotated cookie)
          if (resp.status === 403) {
            const firstErr = (await resp.clone().json().catch(() => ({}))) as { error?: string };
            if (firstErr.error && /csrf|workspace session/i.test(firstErr.error)) {
              csrfTokenRef.current = null;
              workspaceTokenRef.current = null;
              await refreshRecentScans(true);
              mutatingHeaders = await buildMutatingHeaders();
              resp = await executeIntakeRequest(submission, mutatingHeaders, controller.signal);
              syncSessionTokensFromResponse(resp);
            }
          }
        } finally {
          window.clearTimeout(timeoutId);
        }

        const data = (await resp.json().catch(() => ({}))) as {
          scanId?: string;
          projectName?: string;
          mode?: ScanMode;
          languageMode?: LanguageSelectionMode;
          error?: string;
        };

        if (!resp.ok || !data.scanId) {
          setIntakeError(data.error || 'Could not start analysis. Please verify your project input.');
          return;
        }

        const cookieAuthConfirmed = resp.headers.get('x-sentinel-cookie-auth') === '1';

        setActiveScanMeta({
          scanId: data.scanId,
          projectName: data.projectName || 'Submitted Project',
          mode: data.mode || submission.mode,
          languageMode: data.languageMode || submission.languageMode,
        });
        setScanStages(DEFAULT_STAGES);
        setScanTelemetry(null);
        setScanStatus('running');
        setScanStartedAtMs(Date.now());
        setScanResult(null);
        connectScanStream(data.scanId, false, !cookieAuthConfirmed);
        navigateTo(buildScanProgressUrl(data.scanId));
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') {
          setIntakeError('Upload timed out after 60 seconds. Try removing large assets or uploading a smaller subset.');
        } else {
          setIntakeError('Network error communicating with the Sentinel analysis server.');
        }
      } finally {
        setIsSubmitting(false);
      }
    },
    [
      buildMutatingHeaders,
      connectScanStream,
      executeIntakeRequest,
      navigateTo,
      refreshRecentScans,
      syncSessionTokensFromResponse,
    ],
  );

  const handleCancelScan = useCallback(async () => {
    const scanId = activeScanMeta?.scanId || (route.kind === 'scanning' ? route.scanId : null);
    if (!scanId || isCancelling) return;
    setIsCancelling(true);
    try {
      const headers = await buildMutatingHeaders({ 'Content-Type': 'application/json' });
      const resp = await fetch(`/api/scan/${encodeURIComponent(scanId)}/cancel`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ reason: 'Cancelled by user from scanning screen.' }),
        credentials: 'same-origin',
      });
      syncSessionTokensFromResponse(resp);
      if (resp.ok) {
        cleanupStreams();
        setScanStatus('cancelled');
        setScanError('Scan cancelled by user. No findings were fabricated or persisted as completed.');
        refreshRecentScans();
      } else {
        const body = (await resp.json().catch(() => ({}))) as { error?: string };
        // If scan already finished right before cancel clicked, let polling pick up the result
        if (resp.status !== 409) {
          setScanError(body.error || 'Could not cancel scan.');
        }
      }
    } catch {
      setScanError('Network error requesting scan cancellation.');
    } finally {
      setIsCancelling(false);
    }
  }, [
    activeScanMeta?.scanId,
    buildMutatingHeaders,
    cleanupStreams,
    isCancelling,
    refreshRecentScans,
    route,
    syncSessionTokensFromResponse,
  ]);

  // Support ?autostart=1 on Home route for automated end-to-end verification
  useEffect(() => {
    if (autostartTriggeredRef.current || route.kind !== 'home') return;
    const params = new URLSearchParams(window.location.search);
    if (params.get('autostart') === '1') {
      autostartTriggeredRef.current = true;
      handleIntakeSubmit({ type: 'fixture', mode: 'fullstack', languageMode: 'auto' });
    }
  }, [handleIntakeSubmit, route.kind]);

  const handleNewScan = useCallback(() => {
    cleanupStreams();
    setIsTransitioning(false);
    setIsCancelling(false);
    setScanError(null);
    setIntakeError(null);
    setRecoveryState(null);
    setHoveredPerspective(null);
    setClassificationRect(null);
    setFocusedSubcategoryIndex(null);
    navigateTo(buildHomeUrl());
    refreshRecentScans();
  }, [cleanupStreams, navigateTo, refreshRecentScans]);

  const handleOpenSavedScan = useCallback(
    (scanId: string) => {
      cleanupStreams();
      setHoveredPerspective(null);
      setFocusedSubcategoryIndex(null);
      navigateTo(buildOverviewUrl(scanId));
    },
    [cleanupStreams, navigateTo],
  );

  const handleDeleteSavedScan = useCallback(
    async (scanId: string) => {
      try {
        const headers = await buildMutatingHeaders();
        const resp = await fetch(`/api/scan/${encodeURIComponent(scanId)}`, {
          method: 'DELETE',
          headers,
          credentials: 'same-origin',
        });
        syncSessionTokensFromResponse(resp);
        if (resp.ok) {
          setRecentScans((prev) => prev.filter((s) => s.scanId !== scanId));
          if (scanResult?.scanId === scanId) {
            setScanResult(null);
          }
        }
      } catch {
        // Ignore transient delete errors
      }
    },
    [buildMutatingHeaders, scanResult?.scanId, syncSessionTokensFromResponse],
  );

  const handleNavigateOverview = useCallback(() => {
    const id = scanResult?.scanId || (route.kind !== 'home' && route.kind !== 'not_found' ? route.scanId : null);
    if (!id) {
      handleNewScan();
      return;
    }
    setHoveredPerspective(null);
    setFocusedSubcategoryIndex(null);
    navigateTo(buildOverviewUrl(id));
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, [handleNewScan, navigateTo, route, scanResult?.scanId]);

  const handleNavigateFindings = useCallback(() => {
    const id = scanResult?.scanId || (route.kind !== 'home' && route.kind !== 'not_found' ? route.scanId : null);
    if (!id) {
      handleNewScan();
      return;
    }
    setHoveredPerspective(null);
    setFocusedSubcategoryIndex(null);
    navigateTo(buildFindingsUrl(id));
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, [handleNewScan, navigateTo, route, scanResult?.scanId]);

  const handleSelectPerspective = useCallback(
    (id: ThreatPerspectiveId) => {
      const scanId =
        scanResult?.scanId || (route.kind !== 'home' && route.kind !== 'not_found' ? route.scanId : null);
      if (!scanId) return;
      setHoveredPerspective(null);
      setFocusedSubcategoryIndex(null);
      navigateTo(buildClassificationUrl(scanId, id));
      window.scrollTo({ top: 0, behavior: 'smooth' });
    },
    [navigateTo, route, scanResult?.scanId],
  );

  const handleCameraControl = useCallback((type: CameraControlSignal['type']) => {
    setCameraControl((prev) => ({ type, seq: (prev?.seq ?? 0) + 1 }));
  }, []);

  const handleSelectFinding = useCallback(
    (finding: Finding, from?: ThreatPerspectiveId | 'findings' | 'overview') => {
      const scanId =
        scanResult?.scanId || (route.kind !== 'home' && route.kind !== 'not_found' ? route.scanId : null);
      if (!scanId) return;
      navigateTo(buildFindingUrl(scanId, finding.id, from));
      window.scrollTo({ top: 0, behavior: 'smooth' });
    },
    [navigateTo, route, scanResult?.scanId],
  );

  const handleSaveReview = async (findingId: string, state: ReviewState) => {
    if (!scanResult) throw new Error('Scan not loaded.');
    const scanId = scanResult.scanId;
    const headers = await buildMutatingHeaders();
    const resp = await fetch(`/api/scan/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(findingId)}/review`, {
      method: 'POST', headers: { ...headers, 'Content-Type': 'application/json' }, credentials: 'same-origin', body: JSON.stringify({ state }),
    });
    syncSessionTokensFromResponse(resp);
    const data = await resp.json() as { review?: Finding['review']; reviewHistory?: Finding['reviewHistory'] };
    if (!resp.ok || !data.review) throw new Error('Review save failed.');
    setScanResult(prev => prev?.scanId === scanId ? { ...prev, findings: prev.findings.map(f => f.id === findingId ? { ...f, review: data.review, reviewHistory: data.reviewHistory } : f) } : prev);
  };

  const handleCompareScan = async (baselineId: string): Promise<NonNullable<ReturnType<typeof compareScanFindings>>> => {
    if (!scanResult) throw new Error('Scan not loaded.');
    const resp = await fetch(`/api/scan/${encodeURIComponent(scanResult.scanId)}/compare/${encodeURIComponent(baselineId)}`, { headers: buildApiHeaders(), credentials: 'same-origin' });
    syncSessionTokensFromResponse(resp);
    const data = await resp.json() as { comparison?: NonNullable<ReturnType<typeof compareScanFindings>> };
    if (!resp.ok || !data.comparison) throw new Error('Comparison unavailable.');
    return data.comparison;
  };

  const handleEnrichFinding = async (findingId: string) => {
    if (!scanResult) return;
    const headers = await buildMutatingHeaders();
    const resp = await fetch(
      `/api/scan/${encodeURIComponent(scanResult.scanId)}/findings/${encodeURIComponent(findingId)}/explain`,
      { method: 'POST', headers, credentials: 'same-origin' },
    );
    syncSessionTokensFromResponse(resp);
    const data = (await resp.json().catch(() => ({}))) as {
      aiEnriched?: Finding['aiEnriched'];
      error?: string;
    };
    if (!resp.ok || !data.aiEnriched) {
      throw new Error(data.error || 'Gemini explanation service unavailable.');
    }
    setScanResult((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        findings: prev.findings.map((f) =>
          f.id === findingId ? { ...f, aiEnriched: data.aiEnriched } : f,
        ),
      };
    });
  };

  const handleFetchRemediationPlan = async (
    findingId: string,
  ): Promise<{ remediationPlan: RemediationPlan; snapshotAvailable: boolean }> => {
    if (!scanResult) {
      throw new Error('No active scan result available.');
    }
    const resp = await fetch(
      `/api/scan/${encodeURIComponent(scanResult.scanId)}/findings/${encodeURIComponent(findingId)}/remediation`,
      { headers: buildApiHeaders(), credentials: 'same-origin' },
    );
    syncSessionTokensFromResponse(resp);
    const data = (await resp.json().catch(() => ({}))) as {
      remediationPlan?: RemediationPlan;
      snapshotAvailable?: boolean;
      error?: string;
    };
    if (!resp.ok || !data.remediationPlan) {
      throw new Error(data.error || 'Unable to generate remediation plan.');
    }
    const plan = data.remediationPlan;
    setScanResult((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        findings: prev.findings.map((f) =>
          f.id === findingId ? { ...f, remediationPlan: plan } : f,
        ),
      };
    });
    return {
      remediationPlan: plan,
      snapshotAvailable: Boolean(data.snapshotAvailable),
    };
  };

  const handleVerifyRemediation = async (
    findingId: string,
    payload: { approved: boolean; patches?: { file: string; proposedCode: string }[] },
  ): Promise<RemediationVerificationResult> => {
    if (!scanResult) {
      throw new Error('No active scan result available.');
    }
    const headers = await buildMutatingHeaders();
    const resp = await fetch(
      `/api/scan/${encodeURIComponent(scanResult.scanId)}/findings/${encodeURIComponent(findingId)}/remediation/apply-and-verify`,
      {
        method: 'POST',
        headers: { ...headers, 'Content-Type': 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify(payload),
      },
    );
    syncSessionTokensFromResponse(resp);
    const data = (await resp.json().catch(() => ({}))) as {
      verification?: RemediationVerificationResult;
      error?: string;
    };
    if (!resp.ok || !data.verification) {
      throw new Error(data.error || 'Remediation verification failed.');
    }
    const verification = data.verification;
    setScanResult((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        findings: prev.findings.map((f) =>
          f.id === findingId ? { ...f, remediationVerification: verification } : f,
        ),
      };
    });
    return verification;
  };

  // Derive active perspective, finding, and screen directly from URL route + hydrated scan
  const selectedPerspective: ThreatPerspectiveId | null =
    route.kind === 'classification'
      ? route.perspectiveId
      : route.kind === 'finding'
        ? route.fromPerspective ||
          scanResult?.findings.find((f) => f.id === route.findingId)?.perspectives[0]?.perspective ||
          null
        : null;

  const selectedFinding =
    route.kind === 'finding' && scanResult && scanResult.scanId === route.scanId
      ? scanResult.findings.find((f) => f.id === route.findingId) || null
      : null;

  const isScanHydrated =
    route.kind !== 'home' &&
    route.kind !== 'not_found' &&
    scanResult !== null &&
    scanResult.scanId === route.scanId;

  const isMissingFinding =
    route.kind === 'finding' && isScanHydrated && !selectedFinding && !recoveryState;

  let activeScreen: ActiveScreen;
  if (route.kind === 'not_found') {
    activeScreen = 'not_found';
  } else if (recoveryState || isMissingFinding) {
    activeScreen = 'recovery';
  } else if (route.kind === 'home') {
    activeScreen = 'home';
  } else if (route.kind === 'scanning' || isTransitioning) {
    activeScreen = 'scanning';
  } else if (route.kind === 'overview') {
    activeScreen = isScanHydrated ? 'overview' : 'recovery';
  } else if (route.kind === 'findings') {
    activeScreen = isScanHydrated ? 'findings' : 'recovery';
  } else if (route.kind === 'classification') {
    activeScreen = isScanHydrated ? 'classification' : 'recovery';
  } else {
    activeScreen = isScanHydrated && selectedFinding ? 'finding' : 'recovery';
  }

  const sceneMode: SceneMode =
    activeScreen === 'home'
      ? 'home'
      : activeScreen === 'scanning'
        ? isTransitioning
          ? 'transition'
          : 'scanning'
        : activeScreen === 'overview'
          ? 'overview'
          : 'classification';

  const webglPaused =
    activeScreen === 'not_found' ||
    activeScreen === 'recovery' ||
    shouldSuspendWebGL(activeScreen, false);

  return (
    <div
      data-sentinel-screen={activeScreen}
      data-webgl-paused={webglPaused ? 'true' : 'false'}
      className="relative min-h-screen w-full overflow-x-hidden bg-[#0B1117] text-[#F1F5F5]"
    >
      {/* Decorative, non-blocking screen reveal. Keyed only by screen, never by progress updates. */}
      <div key={activeScreen} aria-hidden="true" className="sentinel-screen-reveal" />
      {/* Keyboard Accessibility Skip Link */}
      <a href="#sentinel-main" className="sentinel-skip-link">
        Skip to main content
      </a>

      {/* Single Shared Three.js WebGL Architecture (suspended on Findings Registry, Finding Detail & recovery views) */}
      <Suspense fallback={<div aria-hidden="true" className="sentinel-scene-placeholder fixed inset-0 pointer-events-none"/>}>
      <SentinelSceneCanvas
        sceneMode={sceneMode}
        paused={webglPaused}
        visualQuality={visualQuality}
        focusedPerspective={selectedPerspective}
        focusedSubcategoryIndex={focusedSubcategoryIndex}
        hoveredPerspective={hoveredPerspective}
        perspectives={scanResult?.perspectives}
        classificationRect={activeScreen === 'classification' ? classificationRect : null}
        cameraControl={cameraControl}
        onHoverPerspective={setHoveredPerspective}
        onSelectPerspective={handleSelectPerspective}
        onProjectAnchors={setProjectedAnchors}
      />
      </Suspense>

      {/* Atmospheric veil */}
      {activeScreen === 'classification' && (
        <div
          aria-hidden="true"
          className="fixed inset-0 z-[5] pointer-events-none bg-gradient-to-r from-[#0B1117]/10 via-[#0B1117]/58 to-[#0B1117]/94"
        />
      )}
      {(activeScreen === 'findings' ||
        activeScreen === 'finding' ||
        activeScreen === 'not_found' ||
        activeScreen === 'recovery') && (
        <div
          aria-hidden="true"
          className="fixed inset-0 z-[5] pointer-events-none bg-[#0B1117]/97"
        />
      )}

      {/* Persistent 3-Zone Top Navigation Bar */}
      <TopBar
        screen={activeScreen}
        scan={isScanHydrated ? scanResult : null}
        selectedPerspective={selectedPerspective}
        selectedFinding={selectedFinding}
        onNavigateOverview={handleNavigateOverview}
        onNavigateFindings={handleNavigateFindings}
        onNavigateClassification={handleSelectPerspective}
        onNewScan={handleNewScan}
        onExportJson={() => scanResult && downloadJsonReport(scanResult)}
        onExportHtml={() => scanResult && downloadHtmlReport(scanResult)}
        onOpenLocalStatus={() => setLocalStatusOpen(true)}
        visualQuality={visualQuality}
        onVisualQualityChange={setVisualQuality}
      />

      {activeScreen === 'findings' && isScanHydrated && scanResult && (
        <ScanManagementPanel key={scanResult.scanId} scan={scanResult} recentScans={recentScans} onCompare={handleCompareScan} />
      )}

      {/* Active Sentinel Screen */}
      <Suspense fallback={<main id="sentinel-main" className="relative z-10 p-8 text-[#B3C0C6]" role="status">Loading workspace...</main>}>
      {activeScreen === 'home' && (
        <HomeIntakeScreen
          isSubmitting={isSubmitting}
          error={intakeError}
          recentScans={recentScans}
          sampleProjects={sampleProjects}
          samplesLoading={samplesLoading}
          samplesError={samplesError}
          onClearError={() => setIntakeError(null)}
          onSubmit={handleIntakeSubmit}
          onOpenScan={handleOpenSavedScan}
          onDeleteScan={handleDeleteSavedScan}
        />
      )}

      {activeScreen === 'scanning' && activeScanMeta && (
        <ScanningOverlay
          projectName={activeScanMeta.projectName}
          mode={activeScanMeta.mode}
          languageMode={activeScanMeta.languageMode}
          stages={scanStages}
          telemetry={scanTelemetry}
          status={scanStatus}
          startedAtMs={scanStartedAtMs}
          isTransitioning={isTransitioning}
          isCoverageIncomplete={
            Boolean(
              scanResult &&
                (scanResult.status === 'partial' ||
                  scanResult.coverage.engineExecution.unavailableEngines > 0 ||
                  scanResult.coverage.engineExecution.partialEngines > 0 ||
                  scanResult.coverage.engineExecution.failedEngines > 0 ||
                  scanResult.coverage.securityChecks.notTestedChecks > 0),
            )
          }
          isCancelling={isCancelling}
          error={scanError}
          onCancel={handleCancelScan}
          onSkipTransition={handleSkipTransition}
          onRetry={handleNewScan}
        />
      )}

      {activeScreen === 'overview' && isScanHydrated && scanResult && (
        <SecurityOverviewScreen
          scan={scanResult}
          hoveredPerspective={hoveredPerspective}
          projectedAnchors={projectedAnchors}
          onHoverPerspective={setHoveredPerspective}
          onSelectPerspective={handleSelectPerspective}
          onSelectFinding={(finding, p) => handleSelectFinding(finding, p ?? 'overview')}
          onOpenFindingsRegistry={handleNavigateFindings}
          onExportJson={() => downloadJsonReport(scanResult)}
          onExportHtml={() => downloadHtmlReport(scanResult)}
        />
      )}

      {activeScreen === 'findings' && isScanHydrated && scanResult && (
        <FindingRegistryScreen
          scan={scanResult}
          filters={findingFilters}
          onFiltersChange={setFindingFilters}
          onSelectFinding={(finding) => handleSelectFinding(finding, 'findings')}
          onBackToOverview={handleNavigateOverview}
          onSelectPerspective={handleSelectPerspective}
          onExportJson={() => downloadJsonReport(scanResult)}
          onExportHtml={() => downloadHtmlReport(scanResult)}
        />
      )}

      {activeScreen === 'classification' && isScanHydrated && scanResult && selectedPerspective && (
        <ClassificationDetailScreen
          scan={scanResult}
          perspectiveId={selectedPerspective}
          onBackOverview={handleNavigateOverview}
          onOpenFindingsRegistry={handleNavigateFindings}
          onSwitchPerspective={handleSelectPerspective}
          onSelectFinding={(finding) => handleSelectFinding(finding, selectedPerspective)}
          onShowcaseRectChange={setClassificationRect}
          onFocusSubcategory={setFocusedSubcategoryIndex}
          onCameraControl={handleCameraControl}
        />
      )}

      {activeScreen === 'finding' && isScanHydrated && scanResult && selectedFinding && (
        <FindingDetailScreen
          scan={scanResult}
          finding={selectedFinding}
          sourcePerspective={selectedPerspective}
          fromView={route.kind === 'finding' ? route.fromView : undefined}
          onBackOverview={handleNavigateOverview}
          onBackFindings={handleNavigateFindings}
          onBackPerspective={handleSelectPerspective}
          onSelectFinding={(f) =>
            handleSelectFinding(
              f,
              route.kind === 'finding' && route.fromView === 'findings'
                ? 'findings'
                : selectedPerspective || undefined,
            )
          }
          onEnrichFinding={handleEnrichFinding}
          reviewPanel={<FindingReviewPanel key={scanResult.scanId + ':' + selectedFinding.id} finding={selectedFinding} onSave={state => handleSaveReview(selectedFinding.id, state)} />}
          onFetchRemediationPlan={handleFetchRemediationPlan}
          onVerifyRemediation={handleVerifyRemediation}
        />
      )}

      {route.kind === 'not_found' && (
        <RouteRecoveryScreen
          kind="not_found"
          title="Page not found"
          message={route.reason}
          detail={`Requested route: ${route.path}`}
          canReturnOverview={Boolean(scanResult)}
          onReturnOverview={scanResult ? () => handleOpenSavedScan(scanResult.scanId) : undefined}
          onReturnHome={handleNewScan}
        />
      )}

      {activeScreen === 'recovery' && recoveryState && (
        <RouteRecoveryScreen
          kind={recoveryState.kind}
          title={recoveryState.title}
          message={recoveryState.message}
          detail={recoveryState.detail}
          stages={recoveryState.stages}
          onRetryLoad={
            recoveryState.retryable ? () => setReloadNonce((n) => n + 1) : undefined
          }
          onReturnHome={handleNewScan}
        />
      )}

      {isMissingFinding && route.kind === 'finding' && (
        <RouteRecoveryScreen
          kind="missing_finding"
          title={`Finding ${route.findingId} not found`}
          message="This finding identifier does not exist in the selected scan's deduplicated findings registry."
          detail={`Scan ID: ${route.scanId}`}
          canReturnOverview
          onReturnOverview={handleNavigateOverview}
          onReturnHome={handleNewScan}
        />
      )}

      </Suspense>
      {localStatusOpen && <Suspense fallback={<div role="status" className="fixed inset-x-4 top-20 z-50 rounded-lg bg-[#192630] p-4">Loading local status...</div>}>
      <LocalStatusPrivacyModal
        open={localStatusOpen}
        onClose={() => setLocalStatusOpen(false)}
        buildApiHeaders={buildApiHeaders}
        buildMutatingHeaders={buildMutatingHeaders}
        onDataRestored={() => {
          void refreshRecentScans(true);
        }}
      />
      </Suspense>}
    </div>
  );
}

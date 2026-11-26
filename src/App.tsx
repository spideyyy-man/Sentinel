import { useCallback, useEffect, useRef, useState } from 'react';
import type {
  Finding,
  ScanMode,
  ScanResult,
  ScanStageState,
  ScanStatus,
  ScanSummaryItem,
  ThreatPerspectiveId,
} from '../shared/types';
import { ClassificationDetailScreen } from './components/ClassificationDetailScreen';
import { FindingDetailScreen } from './components/FindingDetailScreen';
import { HomeIntakeScreen, type IntakeSubmission } from './components/HomeIntakeScreen';
import { RouteRecoveryScreen, type RecoveryKind } from './components/RouteRecoveryScreen';
import { ScanningOverlay } from './components/ScanningOverlay';
import { SecurityOverviewScreen } from './components/SecurityOverviewScreen';
import { TopBar, type ActiveScreen } from './components/TopBar';
import {
  SentinelSceneCanvas,
  type CameraControlSignal,
  type ProjectedThreatAnchor,
  type SceneMode,
  type ShowcaseRect,
} from './three/SentinelSceneCanvas';
import { shouldSuspendWebGL } from './three/sceneLifecycle';
import { downloadHtmlReport, downloadJsonReport } from './utils/reportExport';
import {
  buildClassificationUrl,
  buildFindingUrl,
  buildHomeUrl,
  buildOverviewUrl,
  buildScanProgressUrl,
  navigateHistory,
  parseRoute,
  type SentinelRoute,
} from './utils/router';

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
  const [route, setRoute] = useState<SentinelRoute>(() =>
    parseRoute(window.location.pathname, window.location.search),
  );
  const [isTransitioning, setIsTransitioning] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [intakeError, setIntakeError] = useState<string | null>(null);
  const [recentScans, setRecentScans] = useState<ScanSummaryItem[]>([]);

  const [activeScanMeta, setActiveScanMeta] = useState<{
    scanId: string;
    projectName: string;
    mode: ScanMode;
  } | null>(null);
  const [scanStages, setScanStages] = useState<ScanStageState[]>(DEFAULT_STAGES);
  const [scanError, setScanError] = useState<string | null>(null);

  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [recoveryState, setRecoveryState] = useState<RecoveryState | null>(null);
  const [reloadNonce, setReloadNonce] = useState(0);

  const [hoveredPerspective, setHoveredPerspective] = useState<ThreatPerspectiveId | null>(null);
  const [projectedAnchors, setProjectedAnchors] = useState<ProjectedThreatAnchor[]>([]);
  const [classificationRect, setClassificationRect] = useState<ShowcaseRect | null>(null);
  const [focusedSubcategoryIndex, setFocusedSubcategoryIndex] = useState<number | null>(null);
  const [cameraControl, setCameraControl] = useState<CameraControlSignal | null>(null);

  const eventSourceRef = useRef<EventSource | null>(null);
  const pollTimerRef = useRef<number | null>(null);
  const transitionTimerRef = useRef<number | null>(null);
  const autostartTriggeredRef = useRef(false);
  const csrfTokenRef = useRef<string | null>(null);

  const cleanupStreams = useCallback(() => {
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

  const syncCsrfFromResponse = useCallback((resp: Response) => {
    const headerToken = resp.headers.get('x-sentinel-csrf-token');
    if (headerToken && headerToken.trim()) {
      csrfTokenRef.current = headerToken.trim();
    }
  }, []);

  const refreshRecentScans = useCallback(async () => {
    try {
      const resp = await fetch('/api/session', { credentials: 'same-origin' });
      syncCsrfFromResponse(resp);
      if (resp.ok) {
        const data = (await resp.json()) as {
          recentScans?: ScanSummaryItem[];
          csrfToken?: string;
        };
        if (typeof data.csrfToken === 'string' && data.csrfToken.trim()) {
          csrfTokenRef.current = data.csrfToken.trim();
        }
        if (Array.isArray(data.recentScans)) {
          setRecentScans(data.recentScans);
        }
      }
    } catch {
      // Non-fatal: session will be created on first scan submission
    }
  }, [syncCsrfFromResponse]);

  const buildMutatingHeaders = useCallback(async (extra?: Record<string, string>) => {
    if (!csrfTokenRef.current) {
      await refreshRecentScans();
    }
    const headers: Record<string, string> = { ...(extra || {}) };
    if (csrfTokenRef.current) {
      headers['X-Sentinel-CSRF'] = csrfTokenRef.current;
    }
    return headers;
  }, [refreshRecentScans]);

  // Initialize anonymous workspace cookie and recent scans on boot
  useEffect(() => {
    refreshRecentScans();
    return () => cleanupStreams();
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
      setScanError(null);
      setRecoveryState(null);
      refreshRecentScans();

      const targetOverview = buildOverviewUrl(result.scanId);
      const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      if (options?.skipTransition || reducedMotion) {
        setIsTransitioning(false);
        if (!options?.preserveSubRoute) {
          navigateTo(targetOverview, { replace: true });
        }
        return;
      }

      // Cinematic ~1.1s time-travel camera transition after genuine backend completion
      setIsTransitioning(true);
      transitionTimerRef.current = window.setTimeout(() => {
        setIsTransitioning(false);
        if (!options?.preserveSubRoute) {
          navigateTo(targetOverview, { replace: true });
        }
      }, 1100);
    },
    [navigateTo, refreshRecentScans],
  );

  const pollScanUntilTerminal = useCallback(
    (scanId: string, preserveSubRoute = false) => {
      let attempts = 0;
      const poll = async () => {
        attempts += 1;
        try {
          const resp = await fetch(`/api/scan/${encodeURIComponent(scanId)}`, {
            credentials: 'same-origin',
          });
          if (!resp.ok) {
            setScanError('Lost connection to the Sentinel analysis session. Please retry.');
            return;
          }
          const data = (await resp.json()) as ScanApiPayload;
          if (data.stages) setScanStages(data.stages);
          if ((data.status === 'completed' || data.status === 'partial') && data.result) {
            completeScanWithTransition(data.result, { preserveSubRoute });
            return;
          }
          if (data.status === 'failed' || data.status === 'interrupted') {
            setScanError(data.error || 'Security analysis did not complete.');
            return;
          }
          if (attempts < 120) {
            pollTimerRef.current = window.setTimeout(poll, 750);
          } else {
            setScanError('Scan status polling timed out. Refresh to check saved results.');
          }
        } catch {
          if (attempts < 8) {
            pollTimerRef.current = window.setTimeout(poll, 1200);
          } else {
            setScanError('Network error while checking analysis progress. Please retry.');
          }
        }
      };
      pollTimerRef.current = window.setTimeout(poll, 400);
    },
    [completeScanWithTransition],
  );

  const connectScanStream = useCallback(
    (scanId: string, preserveSubRoute = false) => {
      cleanupStreams();

      const es = new EventSource(`/api/scan/${encodeURIComponent(scanId)}/events`);
      eventSourceRef.current = es;

      es.onmessage = (event) => {
        try {
          const payload = JSON.parse(event.data) as {
            type: 'stage' | 'complete' | 'error';
            stages?: ScanStageState[];
            result?: ScanResult;
            error?: string;
          };
          if (payload.stages) {
            setScanStages(payload.stages);
          }
          if (payload.type === 'complete' && payload.result) {
            es.close();
            eventSourceRef.current = null;
            completeScanWithTransition(payload.result, { preserveSubRoute });
          } else if (payload.type === 'error') {
            es.close();
            eventSourceRef.current = null;
            setScanError(payload.error || 'Security analysis failed unexpectedly.');
          }
        } catch {
          // Ignore malformed keepalive frames
        }
      };

      es.onerror = () => {
        es.close();
        eventSourceRef.current = null;
        // Seamless automatic polling fallback if SSE disconnects mid-scan or right at completion
        pollScanUntilTerminal(scanId, preserveSubRoute);
      };
    },
    [cleanupStreams, completeScanWithTransition, pollScanUntilTerminal],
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

    // Active live scan already streaming in place
    if (route.kind === 'scanning' && activeScanMeta?.scanId === scanId && eventSourceRef.current) {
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

        if (data.status === 'running') {
          setActiveScanMeta({
            scanId: data.scanId,
            projectName: data.projectName || 'Active Analysis',
            mode: data.mode || 'fullstack',
          });
          setScanStages(data.stages && data.stages.length > 0 ? data.stages : DEFAULT_STAGES);
          setScanError(null);
          setRecoveryState(null);
          connectScanStream(data.scanId, route.kind !== 'scanning');
          return;
        }

        if ((data.status === 'interrupted' || data.status === 'failed') && !data.result) {
          setScanResult(null);
          setRecoveryState({
            kind: 'interrupted',
            title:
              data.status === 'interrupted'
                ? 'Analysis interrupted before completion'
                : 'Security analysis failed',
            message:
              data.error ||
              'This scan did not finish cleanly (for example, due to a server restart) and is never reported as completed.',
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
    connectScanStream,
    isTransitioning,
    navigateTo,
    reloadNonce,
    route,
    scanResult,
  ]);

  const handleIntakeSubmit = useCallback(
    async (submission: IntakeSubmission) => {
      setIsSubmitting(true);
      setIntakeError(null);
      setScanError(null);
      setRecoveryState(null);

      try {
        const mutatingHeaders = await buildMutatingHeaders();
        const controller = new AbortController();
        const timeoutId = window.setTimeout(() => controller.abort(), 60_000);
        let resp: Response;
        try {
          if (submission.type === 'zip' && submission.zipFile) {
            const formData = new FormData();
            formData.append('archive', submission.zipFile);
            formData.append('mode', submission.mode);
            resp = await fetch('/api/scan/zip', {
              method: 'POST',
              headers: mutatingHeaders,
              body: formData,
              credentials: 'same-origin',
              signal: controller.signal,
            });
          } else if (submission.type === 'folder' && submission.folderFiles) {
            const formData = new FormData();
            formData.append('projectName', submission.folderName || 'local-folder');
            formData.append('mode', submission.mode);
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
            resp = await fetch('/api/scan/files', {
              method: 'POST',
              headers: mutatingHeaders,
              body: formData,
              credentials: 'same-origin',
              signal: controller.signal,
            });
          } else if (submission.type === 'github' && submission.githubUrl) {
            resp = await fetch('/api/scan/github', {
              method: 'POST',
              headers: { ...mutatingHeaders, 'Content-Type': 'application/json' },
              body: JSON.stringify({
                repoUrl: submission.githubUrl,
                mode: submission.mode,
              }),
              credentials: 'same-origin',
              signal: controller.signal,
            });
          } else {
            resp = await fetch('/api/scan/fixture', {
              method: 'POST',
              headers: { ...mutatingHeaders, 'Content-Type': 'application/json' },
              body: JSON.stringify({ mode: submission.mode }),
              credentials: 'same-origin',
              signal: controller.signal,
            });
          }
          syncCsrfFromResponse(resp);
        } finally {
          window.clearTimeout(timeoutId);
        }

        const data = (await resp.json().catch(() => ({}))) as {
          scanId?: string;
          projectName?: string;
          mode?: ScanMode;
          error?: string;
        };

        if (!resp.ok || !data.scanId) {
          setIntakeError(data.error || 'Could not start analysis. Please verify your project input.');
          return;
        }

        setActiveScanMeta({
          scanId: data.scanId,
          projectName: data.projectName || 'Submitted Project',
          mode: data.mode || submission.mode,
        });
        setScanStages(DEFAULT_STAGES);
        setScanResult(null);
        navigateTo(buildScanProgressUrl(data.scanId));
        connectScanStream(data.scanId);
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
    [buildMutatingHeaders, connectScanStream, navigateTo, syncCsrfFromResponse],
  );

  // Support ?autostart=1 on Home route for automated end-to-end verification
  useEffect(() => {
    if (autostartTriggeredRef.current || route.kind !== 'home') return;
    const params = new URLSearchParams(window.location.search);
    if (params.get('autostart') === '1') {
      autostartTriggeredRef.current = true;
      handleIntakeSubmit({ type: 'fixture', mode: 'fullstack' });
    }
  }, [handleIntakeSubmit, route.kind]);

  const handleNewScan = useCallback(() => {
    cleanupStreams();
    setIsTransitioning(false);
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
        syncCsrfFromResponse(resp);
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
    [buildMutatingHeaders, scanResult?.scanId, syncCsrfFromResponse],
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
    (finding: Finding, perspective?: ThreatPerspectiveId) => {
      const scanId =
        scanResult?.scanId || (route.kind !== 'home' && route.kind !== 'not_found' ? route.scanId : null);
      if (!scanId) return;
      navigateTo(buildFindingUrl(scanId, finding.id, perspective));
      window.scrollTo({ top: 0, behavior: 'smooth' });
    },
    [navigateTo, route, scanResult?.scanId],
  );

  const handleEnrichFinding = async (findingId: string) => {
    if (!scanResult) return;
    const headers = await buildMutatingHeaders();
    const resp = await fetch(
      `/api/scan/${encodeURIComponent(scanResult.scanId)}/findings/${encodeURIComponent(findingId)}/explain`,
      { method: 'POST', headers, credentials: 'same-origin' },
    );
    syncCsrfFromResponse(resp);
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
      className="relative min-h-screen w-full overflow-x-hidden bg-[#0B1015] text-[#F4F7F6]"
    >
      {/* Single Shared Three.js WebGL Architecture (suspended on Screen 04 Finding Detail & recovery views) */}
      <SentinelSceneCanvas
        sceneMode={sceneMode}
        paused={webglPaused}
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

      {/* Atmospheric veil */}
      {activeScreen === 'classification' && (
        <div
          aria-hidden="true"
          className="fixed inset-0 z-[5] pointer-events-none bg-gradient-to-r from-[#0B1015]/10 via-[#0B1015]/55 to-[#0B1015]/92"
        />
      )}
      {(activeScreen === 'finding' || activeScreen === 'not_found' || activeScreen === 'recovery') && (
        <div
          aria-hidden="true"
          className="fixed inset-0 z-[5] pointer-events-none bg-[#0B1015]/97"
        />
      )}

      {/* Persistent 3-Zone Top Navigation Bar */}
      <TopBar
        screen={activeScreen}
        scan={isScanHydrated ? scanResult : null}
        selectedPerspective={selectedPerspective}
        selectedFinding={selectedFinding}
        onNavigateOverview={handleNavigateOverview}
        onNavigateClassification={handleSelectPerspective}
        onNewScan={handleNewScan}
        onExportJson={() => scanResult && downloadJsonReport(scanResult)}
        onExportHtml={() => scanResult && downloadHtmlReport(scanResult)}
      />

      {/* Active Sentinel Screen */}
      {activeScreen === 'home' && (
        <HomeIntakeScreen
          isSubmitting={isSubmitting}
          error={intakeError}
          recentScans={recentScans}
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
          stages={scanStages}
          isTransitioning={isTransitioning}
          error={scanError}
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
          onSelectFinding={handleSelectFinding}
          onExportJson={() => downloadJsonReport(scanResult)}
          onExportHtml={() => downloadHtmlReport(scanResult)}
        />
      )}

      {activeScreen === 'classification' && isScanHydrated && scanResult && selectedPerspective && (
        <ClassificationDetailScreen
          scan={scanResult}
          perspectiveId={selectedPerspective}
          onBackOverview={handleNavigateOverview}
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
          onBackOverview={handleNavigateOverview}
          onBackPerspective={handleSelectPerspective}
          onSelectFinding={(f) => handleSelectFinding(f, selectedPerspective || undefined)}
          onEnrichFinding={handleEnrichFinding}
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
    </div>
  );
}

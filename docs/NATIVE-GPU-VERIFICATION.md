# Sentinel V1 — Native Hardware GPU WebGL Verification Guide

## 1. Why Separate Native GPU Validation Is Required
- Automated browser tests in headless Linux containers execute WebGL through **Google SwiftShader** (software CPU rasterization), where Sentinel deliberately throttles frame pacing (`afterDraw` + `fenceSync`, DPR 1, antialiasing off) to keep CI responsive.
- Software-rasterized FPS measurements **must never** be reported as real-world desktop hardware GPU performance.
- Before final production release sign-off, run this repeatable verification on a physical desktop/laptop with hardware-accelerated WebGL2 (e.g., Apple Silicon M-series, Intel Iris Xe, AMD Radeon, or NVIDIA GeForce).

---

## 2. Enabling Development-Only WebGL Diagnostics

Sentinel includes a strictly development-only diagnostics hook (`?webgl_diag=1`) inside `src/three/SentinelSceneCanvas.tsx`.
- Gated behind `import.meta.env.DEV` so **zero diagnostics UI or `window.__SENTINEL_WEBGL_DIAG__` globals exist in production builds (`npm run build`)**.
- Runs strictly locally in browser memory; never sends telemetry to any server.

### Step 1: Launch Sentinel Locally in Development Mode
```bash
npm run dev
```
Open Chrome, Safari, or Firefox on a hardware-GPU machine at:
```
http://localhost:3000/?webgl_diag=1
```

### Step 2: Confirm Hardware GPU Acceleration
Verify the bottom-left `DEV WebGL Diag` badge (or DevTools Console `window.__SENTINEL_WEBGL_DIAG__`) reports:
- `isSoftwareGl: false`
- `gpuRenderer`: real hardware GPU string (e.g., `ANGLE (Apple, Apple M2, OpenGL 4.1)` or `ANGLE (NVIDIA, NVIDIA GeForce ...)`), **not** `SwiftShader` or `llvmpipe`.

---

## 3. Reproducible Benchmark Matrix

Measure each screen for 15 seconds while performing normal user interactions (subtle cursor movement, hover, camera orbit/zoom):

| Screen | Interaction | Pass Criteria (Hardware GPU) |
| :--- | :--- | :--- |
| **01 Home Intake** | Idle + cursor parallax over hero architecture model | Avg FPS >= 55, P95 frame render <= 16.6 ms, stable `geometries` & `textures` counts |
| **02 Scanning Overlay** | Trigger "Scan test fixture" and watch transition into Overview | Smooth transition without frame stalls > 50 ms |
| **03 Spatial Security Overview** | Hover across all 6 threat sculptures + click one perspective | Avg FPS >= 55, crisp anchor labels, zero jitter, `drawCalls` bounded and stable |
| **03b Classification Detail** | Drag-orbit, wheel-zoom, click camera controls, switch all 6 perspectives | Avg FPS >= 55, centered sculpture framing, zero leaked geometries across perspective switches |
| **04 Finding Detail** | Navigate into a finding (`data-webgl-paused="true"`) | Render loop hard-suspends (`framesRecorded` stops incrementing; ~0% GPU usage while reading) |
| **Tab Switch & Resume** | Switch browser tab away for 5s, return to Overview | Loop pauses while hidden and resumes cleanly on visibility return |

---

## 4. WebGL Context Loss & Recovery Check
In browser DevTools console while on Overview (`/?webgl_diag=1`):
```js
const canvas = document.querySelector('[data-testid="sentinel-3d-canvas"] canvas');
const gl = canvas.getContext('webgl2') || canvas.getContext('webgl');
const ext = gl.getExtension('WEBGL_lose_context');
ext.loseContext();
// Confirm fallback background appears (`[data-testid="sentinel-3d-fallback"]`) and 2D dashboard stays usable.
setTimeout(() => ext.restoreContext(), 1500);
// Confirm WebGL canvas restores without unhandled errors.
```

---

## 5. Production Bundle Verification (Diagnostics Stripped)
Confirm the diagnostics overlay is absent in production builds:
```bash
npm run build
NODE_ENV=production SENTINEL_STORAGE_PROVIDER=sqlite SENTINEL_ALLOW_SINGLE_INSTANCE_SQLITE=true \
  SENTINEL_SESSION_SECRET="$(openssl rand -base64 36)" node dist/server.mjs
```
Open `http://localhost:3000/?webgl_diag=1` and confirm:
- `[data-testid="sentinel-webgl-diag"]` is **not** rendered.
- `window.__SENTINEL_WEBGL_DIAG__` is `undefined`.

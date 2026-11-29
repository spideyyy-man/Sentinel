import type { EngineExecutionRecord } from '../../shared/types';

export interface EngineMetricBucket {
  executed: number;
  partial: number;
  unavailable: number;
  skipped: number;
  failed: number;
}

export interface OperationalMetricsSnapshot {
  uptimeSec: number;
  scans: {
    started: number;
    active: number;
    completed: number;
    partial: number;
    failed: number;
    interrupted: number;
    timedOut: number;
  };
  scanDurationMs: {
    samples: number;
    avg: number;
    p95: number;
    max: number;
  };
  engines: Record<string, EngineMetricBucket>;
  governance: {
    uploadFailures: number;
    rateLimitHits: number;
    concurrencyLimitHits: number;
    csrfRejections: number;
    originRejections: number;
    geminiExplainCalls: number;
    geminiExplainFailures: number;
  };
}

export class OperationalMetricsRegistry {
  private readonly startedAt = Date.now();
  private scansStarted = 0;
  private activeScans = 0;
  private scansCompleted = 0;
  private scansPartial = 0;
  private scansFailed = 0;
  private scansInterrupted = 0;
  private scansTimedOut = 0;
  private readonly durations: number[] = [];
  private readonly engineCounters = new Map<string, EngineMetricBucket>();
  private uploadFailures = 0;
  private rateLimitHits = 0;
  private concurrencyLimitHits = 0;
  private csrfRejections = 0;
  private originRejections = 0;
  private geminiExplainCalls = 0;
  private geminiExplainFailures = 0;

  recordScanStarted(): void {
    this.scansStarted += 1;
    this.activeScans += 1;
  }

  recordScanFinished(
    status: 'completed' | 'partial' | 'failed' | 'interrupted' | 'cancelled',
    durationMs?: number,
    engines?: EngineExecutionRecord[],
    options?: { timedOut?: boolean },
  ): void {
    this.activeScans = Math.max(0, this.activeScans - 1);
    if (status === 'completed') this.scansCompleted += 1;
    else if (status === 'partial') this.scansPartial += 1;
    else if (status === 'failed') this.scansFailed += 1;
    else if (status === 'interrupted' || status === 'cancelled') this.scansInterrupted += 1;

    if (options?.timedOut) {
      this.scansTimedOut += 1;
    }

    if (typeof durationMs === 'number' && Number.isFinite(durationMs) && durationMs >= 0) {
      this.durations.push(Math.round(durationMs));
      if (this.durations.length > 100) {
        this.durations.shift();
      }
    }

    if (engines) {
      for (const engine of engines) {
        let bucket = this.engineCounters.get(engine.id);
        if (!bucket) {
          bucket = { executed: 0, partial: 0, unavailable: 0, skipped: 0, failed: 0 };
          this.engineCounters.set(engine.id, bucket);
        }
        bucket[engine.status] = (bucket[engine.status] || 0) + 1;
      }
    }
  }

  recordInterruptedRecovery(count: number): void {
    if (count > 0) {
      this.scansInterrupted += count;
    }
  }

  recordUploadFailure(): void {
    this.uploadFailures += 1;
  }

  recordRateLimitHit(): void {
    this.rateLimitHits += 1;
  }

  recordConcurrencyLimitHit(): void {
    this.concurrencyLimitHits += 1;
  }

  recordCsrfRejection(): void {
    this.csrfRejections += 1;
  }

  recordOriginRejection(): void {
    this.originRejections += 1;
  }

  recordGeminiExplain(ok: boolean): void {
    this.geminiExplainCalls += 1;
    if (!ok) this.geminiExplainFailures += 1;
  }

  getSnapshot(): OperationalMetricsSnapshot {
    const sorted = [...this.durations].sort((a, b) => a - b);
    const samples = sorted.length;
    const avg = samples > 0 ? Math.round(sorted.reduce((sum, n) => sum + n, 0) / samples) : 0;
    const p95 = samples > 0 ? sorted[Math.min(samples - 1, Math.floor(samples * 0.95))] : 0;
    const max = samples > 0 ? sorted[samples - 1] : 0;

    const engines: Record<string, EngineMetricBucket> = {};
    for (const [id, bucket] of this.engineCounters.entries()) {
      engines[id] = { ...bucket };
    }

    return {
      uptimeSec: Math.round((Date.now() - this.startedAt) / 1000),
      scans: {
        started: this.scansStarted,
        active: this.activeScans,
        completed: this.scansCompleted,
        partial: this.scansPartial,
        failed: this.scansFailed,
        interrupted: this.scansInterrupted,
        timedOut: this.scansTimedOut,
      },
      scanDurationMs: {
        samples,
        avg,
        p95,
        max,
      },
      engines,
      governance: {
        uploadFailures: this.uploadFailures,
        rateLimitHits: this.rateLimitHits,
        concurrencyLimitHits: this.concurrencyLimitHits,
        csrfRejections: this.csrfRejections,
        originRejections: this.originRejections,
        geminiExplainCalls: this.geminiExplainCalls,
        geminiExplainFailures: this.geminiExplainFailures,
      },
    };
  }
}

export const sentinelMetrics = new OperationalMetricsRegistry();

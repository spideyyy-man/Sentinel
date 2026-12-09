# Core V6 performance profiling

Run `npm run sentinel:profile-monitor` with the pinned Node runtime. The command creates temporary synthetic folders only, runs one unprofiled warm-up and five profiled observations per workload, compares complete fingerprints on every run, emits aggregate JSON, and removes the temporary folders. Release CI exercises the same three workloads with three repeats.

| Workload | Files | Bytes per file | Total |
|---|---:|---:|---:|
| Small files | 256 | 4096 | 1 MiB |
| Many files | 1024 | 4096 | 4 MiB |
| Larger files | 16 | 1048576 | 16 MiB |

The profile reports wall time and phase timings for directory enumeration/checks, file setup, reading/hashing, final validation/close, and residual time. It reports median, nearest-rank p95, minimum and maximum, plus individual samples and aggregate read counts. These phases include I/O wait and profiler overhead, not exclusive CPU time. With three or five repeats, p95 is the maximum; it is not a reliable tail-latency estimate. No project paths, file contents or content fingerprints are exported.

The optional profiling callback does not change the observation format or reuse previous file hashes. No result or completed profile is published on cancellation or observation failure. The ordinary scan/monitor path remains sequential and coverage checks remain intact.

Compare candidates under the same toolchain, hardware, workloads and cache conditions. Run larger repeated trials before selecting concurrency or caching policy. CI measurements are exploratory, not production throughput guarantees; RSS and CPU profiling remain separate work.

## Bounded parallel observations

The internal `observeFolder(folder, { concurrency: 2 })` option accepts integer values 1–4 and defaults to 1. Only sibling file reads overlap, with one 64 KiB scratch buffer per active slot. Directory traversal remains ordered, aggregate hash records are committed in deterministic traversal order, and the global byte budget is reserved before reading. Failed batches drain all workers before returning an error. Analysis input collection remains sequential. The parallel option does not enable caching, skip hashes, or alter the observation format. It is experimental and is not enabled by the normal CLI or assessment worker.

The paired CI benchmark uses the same 512-file synthetic directory for all three concurrency levels, one warm-up and three alternating-order repetitions. Compare wall-clock medians rather than the individual phase totals: in parallel mode, phase timings are summed across overlapping operations and may exceed elapsed wall time. No default change is justified until measured speed, cancellation and compatibility results have been reviewed.

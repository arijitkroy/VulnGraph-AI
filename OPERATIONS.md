# Background jobs and monitoring

## Deployment

Back up the database before upgrading. Use the provision and migration services in [the stack guide](STACK.md) before starting the new API and workers. PostgreSQL migration 012 adds job transitions and 013 adds queued reports and worker archive access. Upgrade the API, scheduler and worker together. To roll back across schema versions, stop writers and restore the matching database backup and application revision together.

Choose a resource profile after creating the private .env described in the stack guide.

```sh
docker compose --env-file .env --env-file profiles/balanced.env up --build -d
```

Replace balanced with lightweight or high-performance. The later file overrides matching .env entries unless the shell already supplies them. These profiles configure budgets independently of the optional BGE and GPU overlays. They are starting points without measured throughput or VRAM guarantees.

| Control | Range or effect |
| --- | --- |
| WORKER_MEMORY, WORKER_CPUS | Compose limits for the worker container |
| WORKER_CONCURRENCY | 1–4 processes, each with its own caches |
| DISPATCH_LIMIT | 1–24 deliveries per queue per workspace per pass |
| EMBED_BATCH_SIZE | 1–64 inputs |
| GRAPH_NEIGHBORS | 1–100 neighbors |
| JOB_TIMEOUT | 120–3600 seconds, soft limit 15 seconds earlier |
| INFERENCE_TIMEOUT | 5–600 seconds for model requests |
| MODEL_KEEP_ALIVE | 0–600 seconds for Ollama, zero requests unloading |
| CACHE_TTL | 0–3600 seconds |
| EMBED_CACHE, QUERY_CACHE | 0–2048 entries each, zero disables the corresponding cache |

When a finite cgroup v2 memory limit is visible to the dispatcher, working set usage of at least 75% reduces dispatch to one per queue per workspace. At 90% dispatch pauses. Otherwise fixed limits apply. This signal is local to the dispatcher and does not measure remote workers or GPU pressure.

Caches hold derived vectors and ranked identifiers with scores in process memory. Keys include workspace, encoder or index configuration and input digests. Rankings also depend on snapshot and completed generation. Expired entries become unusable on lookup. Restart all API and worker processes for immediate memory eviction. Reindex after changing model weights and use distinct model revisions.

## Job lifecycle

In distributed mode the scheduler sends eligible PostgreSQL rows to Celery via Redis. QUEUED and SENT precede RUNNING. The stage identifies the work, and units and total describe the current batch stage only. GET /api/v1/jobs/history returns up to 100 visible transitions. Pass the oldest event ID as before for the next page. History begins at migration and excludes intermediate count updates. Event metadata can survive snapshot deletion.

Delivery can repeat. Workers claim by state and generation or report attempt. Stale deliveries become eligible after two minutes and running work after JOB_TIMEOUT plus one minute. Analysis jobs allow three attempts with 5 and 10 second retry delays for transient failures. Invalid inputs require a corrected upload. Cancellation invalidates publication rights and may take until a checkpoint or timeout to stop work. Purge must finish to remove external index data.

The distributed Reports panel queues saved copies. API clients can POST /api/v1/snapshots/{id}/report/{format}?queued=true, GET /api/v1/snapshots/{id}/report-jobs and POST /api/v1/snapshots/{id}/report-jobs/{job}/cancel. Matching active requests from one actor share a job. Reports use evidence available during processing. Validation here assembles imported evidence and review annotations. Dependency enrichment depends on format. Archived copies remain subject to retention. Direct downloads, interactive queries, initial evidence imports and SQLite report saves remain synchronous.

## Signals

All paths below use /api/v1. GET /live indicates the process responds. GET /health checks the database. GET /ready additionally checks Redis in distributed mode and returns 503 on dependency failure. Readiness does not certify worker capacity, models or index services.

Deployment operators can refresh Settings → Operations or request GET /operations?fmt=json or fmt=csv. GET /metrics exposes Prometheus text with the same authentication requirements. Set PROMETHEUS_ENABLED=0 to disable that endpoint. Keep monitoring credentials private.

- API timing measures time to response start, excluding streamed body completion. Correlate requests using X-Request-ID.
- API counters span users of that process and reset on restart. Worker attempt summaries are separate JSON log entries. Hard termination can prevent a summary.
- Queue depth includes QUEUED and SENT. Database totals follow row visibility and retained history. Terminal durations sum available durations for completed and failed rows. Missing durations can occur after interruption. Feed state covers the shared catalog.
- Token counts depend on model responses. Missing usage, including interrupted streams, is unknown. Timing and usage do not establish retrieval accuracy or citation quality. Keep detailed research traces private because they can contain queries and evidence.

## Owner verification plan

On an isolated deployment with disposable authorized inputs, confirm migration and role boundaries, duplicate delivery handling, cancellation during indexing and rendering, worker interruption recovery and archive retention. Check that broker loss changes readiness, verify monitoring access and inspect logs for redaction. Record hardware, model revisions, profile and workload before measuring resources. Use independently labeled data for any accuracy evaluation. These runtime checks were left to the owner under the testing exclusion.

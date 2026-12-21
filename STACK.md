# Distributed deployment

The default Compose file builds a Next.js App Router static export and serves it from FastAPI on one origin. Only the loopback web port is published. [Logical workspaces](ACCESS.md) share one infrastructure deployment. Keep the service private. The original SQLite installation remains separate.

Read [deployment hardening](HARDENING.md) before upgrading, enabling HTTPS or requiring MFA.

## First deployment on Windows

Use Docker Desktop with Linux containers, Compose v2 and Python 3.12. From the repository root in PowerShell, run the following once.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe scripts/configure.py
docker compose up --build -d
docker compose ps
```

Open http://127.0.0.1:8080 and sign in as admin in workspace local. The helper prompts twice for the password and writes an Argon2id hash and seven random service credentials plus the MFA encryption key. It refuses to overwrite .env. Restrict file access to the operator. For existing volumes back up .env and use scripts/upgrade_secrets.py to append missing credentials. Use hex service passwords for Redis URL compatibility. Avoid shell variables overriding .env. Changing a password in .env alone does not rotate credentials inside initialized volumes.

The PostgreSQL initialization SQL creates a separate login with public schema creation privileges on an empty database volume. The provision service prepares restricted runtime logins. The separate migrate service applies ordered migrations in migrations/postgres under an advisory lock. No automatic SQLite conversion is provided. Reimport original archives and records into the new workspace. Keep the previous database for historical decisions. Perform consistent offline backups of .env and all volumes together. Never mix a restored database with unrelated index or broker volumes. To stop, use docker compose down without the volume deletion flag.

For manual UI compilation, use Node 24, run npm ci and npm run build from web, then restart the API from the project root. Without web/out the native profile uses the original frontend. The container always builds Next.js. For distributed operation keep one API process, a dedicated scheduler and a worker. Do not set PGHOST for SQLite operation.

## Model choices

| Deployment | Configuration |
|---|---|
| Lightweight CPU | Base Compose, no model variables. Qdrant sparse search, Neo4j relationships and term coverage reranking |
| Local Ollama | Set EMBED_MODEL to a locally available embedding model and optionally CHAT_MODEL to a structured-output model. Docker Desktop must be able to reach the trusted host on port 11434 |
| BGE CPU | Supply complete local directories models/bge-m3 and models/bge-reranker-v2-m3. Apply compose.bge.yaml over compose.yaml |
| BGE GPU | Additionally apply compose.gpu.yaml to move the encoder to an NVIDIA container. Reranking stays on CPU |

```powershell
docker compose -f compose.yaml -f compose.bge.yaml up --build -d
docker compose -f compose.yaml -f compose.bge.yaml -f compose.gpu.yaml up --build -d
```

Choose one command. Use the same file list for subsequent lifecycle commands. The optional services use Hugging Face Text Embeddings Inference with read-only local weights and offline model loading. Obtain the two BAAI models independently under their respective licenses. Confirm image, tokenizer, model architecture and GPU compatibility before use. Budget 5 GiB per model container in addition to database and application resources. These are configuration caps. No VRAM fit or throughput is established. The optional TEI profile has not been launched. For a standalone local reranker use RERANK_URL=http://host.docker.internal:8081 with a compatible /rerank endpoint. Leave unset for lexical coverage.

Increment MODEL_REVISION whenever replacing weights under the same name. Restart all application services with matching settings and use Assistant → Reindex snapshot on every populated snapshot. The model name, endpoint and revision select a new Qdrant collection. Old model collections retain previous points until snapshot deletion. No model is downloaded by the API.

## Data flow

```mermaid
sequenceDiagram
 participant UI as Next.js
 participant API as FastAPI
 participant PG as PostgreSQL
 participant W as Celery via Redis
 participant Q as Qdrant
 participant N as Neo4j
 UI->>API: Archive or GitHub ref
 API->>PG: Snapshot and queued payload
 W->>PG: Claim current job generation
 W->>PG: Save inventory and clear payload
 UI->>API: Imported evidence
 API->>PG: Records and index request
 W->>Q: Upsert missing point IDs
 W->>N: Merge literal mentions
 W->>PG: Mark index available
 UI->>API: Evidence query
 API->>Q: Snapshot and type filters
 API->>N: Optional shared references
 API->>PG: Save trace
 API-->>UI: Ranked context and optional summary
```

Redis carries workspace identifiers, job identifiers and generation numbers. PostgreSQL retains one current analysis job per snapshot, transition history and independent [report jobs](OPERATIONS.md). The five-second scheduler redispatches stale deliveries after two minutes and stale running jobs after JOB_TIMEOUT plus one minute. The default Celery hard limit is fifteen minutes. Failed operations have up to three claims, except invalid archives which need a fresh upload. A newer generation supersedes older work. A separate transaction serializes mutations by snapshot. Cancellation prevents publishing an in-flight parse. Snapshot deletion removes authoritative records and queues asynchronous cleanup. Check Recent jobs for failures and retry failed index or purge work. Do not assume deletion is complete while purge is pending.

## Retrieval protocol

[Repository navigation](INGESTION.md) has its own collection and optional embedding configuration. Assistant search is restricted to imported findings and knowledge documents. No source code goes to the model. Qdrant stores deterministic UUIDs with hashed sparse terms and optional cosine embeddings in batches of 24. Snapshot and kind filters precede ranking. Neo4j stores scoped record keys and hashed file or CVE/CWE mentions with literal provenance. A shared mention is a two-hop association, never evidence of applicability. The browser Graph view independently shows inventory relationships.

1. Choose sparse, dense, hybrid, graph, reranked, adaptive or corrective. Dense and hybrid require an encoder. Graph and reranked operate without one. Adaptive routing uses clause count, query length and referenced IDs.
2. Retrieve up to 30 hits per channel per query. Adaptive modes add up to three clauses. A single corrective pass can search three additional terms and promote exact identifier matches. Graph expansion uses five seeds and at most thirty neighbors.
3. Fuse reciprocal ranks with constant 60. Graph contributions have weight 0.45. Normalize by the maximum and rerank up to 24 candidates in adaptive, corrective or reranked mode. RERANK_WEIGHT defaults to 0.45. Adaptive modes additionally give up to 0.05 each for operator-listed provenance and evidence-supported review state before dividing by 1.1. TRUSTED_SOURCES is an optional pipe-separated list of exact source labels. Labels can be forged. MIN_COSINE defaults to 0.25.
4. Deduplicate context strings and keep up to six within CONTEXT_CHARS, default 10000. Empty matches, missing requested identifiers, lack of literal overlap or conflicting open and closed decisions for the same rule and location can suppress inference. These checks do not establish truth or detect arbitrary textual contradictions.
5. Optional Ollama output must match the response schema. Citation numbers and recognized CVE, CWE and GHSA mentions are checked against cited context. Independently inspect every summary. File paths, versions, free-text claims and factual entailment are not automatically validated.

The assistant exports the latest fifty account-specific traces with raw channel scores, fused and reranked scores, context, selected keys, model settings, expansion counts and stage timings. An absent summary may mean that generation is disabled. A failed model request returns an error. Redact traces before sharing.

## Additional API operations

Use the authentication and write headers in README.md. All paths below are relative to /api/v1.

| Method and path | Purpose |
|---|---|
| GET /jobs | Latest 100 job states |
| GET /jobs/events | Authenticated SSE changes with three-second checks and bounded stream lifetime |
| POST /jobs/{sid}/retry | Admin retry of a failed purge or index |
| POST /snapshots/{sid}/index | Admin request to resynchronize a completed snapshot |
| GET /metrics | Deployment operator Prometheus text counts subject to row policies for jobs, records, snapshots, traces and reviews |
| POST /snapshots/{sid}/search | JSON query, mode and optional kind of all, finding or knowledge |

Health checks cover metadata availability only. For 409 index errors inspect job state, ensure model settings match and request reindexing. For 502 responses check Qdrant, Neo4j and model readiness. If jobs remain queued inspect scheduler and worker service logs locally. The API emits request durations using route templates. Keep infrastructure logs private.

## Advisory services

The existing Celery scheduler also dispatches eligible advisory refreshes. Workers share one queue with repository jobs, so large refreshes can delay parsing. See [feed setup, licensing, REST operations and coverage](ADVISORIES.md). All schedules default to disabled. SQLite supports manual API refresh only.

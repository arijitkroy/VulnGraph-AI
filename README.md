# VulnGraph AI

Local console for reviewing existing SARIF findings alongside a repository inventory and operator-supplied references. This is a partial implementation. Read [coverage](COMPLETION.md) and [handling restrictions](SECURITY.md) before use.

## Recommended deployment

**Upgrading an existing installation?** Read the [MFA, HTTPS and PostgreSQL migration guide](HARDENING.md) first. The distributed profile requires two additional database credentials.

Follow [the distributed setup guide](STACK.md) for Next.js, PostgreSQL, Celery, Redis, Qdrant and Neo4j. It covers initial credentials, migration boundaries, optional BGE profiles, job recovery and advanced retrieval.

## Standalone Windows PowerShell setup (SQLite)

Use Python 3.12 from the project root. Keep one Uvicorn process. Run the following in one session.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:ADMIN_HASH = .\.venv\Scripts\python.exe -c "from argon2 import PasswordHasher; import getpass; print(PasswordHasher().hash(getpass.getpass()))"
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8080 --no-access-log --no-proxy-headers
```

Open http://127.0.0.1:8080 and sign in as admin in workspace local. See [accounts and workspace boundaries](ACCESS.md) for named users, grants and upgrade steps. Startup applies ordered SQLite migrations to data/console.db. DATA_DIR selects another folder. Native startup reads process variables only. Repeat the password command with REVIEWER_HASH or VIEWER_HASH to enable those accounts before starting.

## Advisory synchronization

Open **Advisories** in the Next.js dashboard to configure public feeds or import offline records. All network schedules start disabled. Use **Dependencies** for local package review. Read [catalog coverage and setup](ADVISORIES.md) before interpreting results.

## Workflow

1. Open Repositories and [choose a GitHub ref, local folder or ZIP/TAR archive](INGESTION.md). Local revision labels are operator assertions. The server records a SHA-256 archive digest. The Next.js build includes the folder picker and GitHub synchronization controls.
2. Review snapshot changes and parser warnings in Overview. Inspect symbols, imports, structural chunks and manifest entries in Explorer. See [coverage and limits](INGESTION.md#structural-coverage) before interpreting results.
3. Under Findings import sanitized SARIF 2.1.0. Check the revision independently. All reported physical locations must match indexed paths and line ranges. See the [finding guide](FINDINGS.md) for optional provenance, package claims and internal scoring.
4. Under Knowledge upload JSON with a documents array. Each object requires nonempty string fields id, source and text. An optional remediation string carries guidance. Use licensed, attributed, reviewed material. Imports are snapshot-specific and deduplicated by normalized content. Maximum 3,000 records per request.
5. Review evidence and score factors, then append a decision and rationale. The Next.js console supports snapshot comparison and local patch previews. Use Reports to export the current state. PDF uses standard fonts with limited Unicode coverage. JSON preserves the most detail. CycloneDX 1.5 output covers only parsed locked components. SARIF export is lossy.
6. Search imported evidence under Assistant. For the distributed profile see [retrieval protocol](STACK.md#retrieval-protocol). In standalone mode, sparse search counts overlapping terms. Dense search uses dot products of Ollama embeddings. Hybrid adds reciprocal ranks with constant 60 over each top 30. Graph mode boosts records sharing files with the top three hits by 0.004. Five records of up to 2,400 characters each form the context. History exposes the latest 50 traces per account and snapshot.

### Standalone model configuration

The default CPU-only profile uses lexical search without model calls. Set EMBED_MODEL to a locally installed Ollama embedding model for dense retrieval (256 records maximum). Set CHAT_MODEL to a local structured-output model for summaries. Use OLLAMA_HOST=127.0.0.1 for native execution or host.docker.internal for Docker Desktop when reachable. Port 11434 is fixed. Keep Ollama private and disable cloud forwarding. GPU selection and memory allocation belong to Ollama. The console requests model unloading after each call. If search returns 502 check model availability, context capacity, JSON schema support, record count and the 60-second HTTP timeout. Clear both model variables and restart for offline lexical operation.

## API

All routes below use /api/v1. Send X-Console: 1 and Content-Length for writes. POST /login accepts JSON with workspace, username, password and an authenticator or recovery code when enrolled. Use Authorization: Bearer followed by the returned token for subsequent requests. GET /openapi.json provides the schema. GET /health checks the configured SQL database. POST /logout invalidates the session.

| Route | Operation |
|---|---|
| /settings | GET effective configuration or PUT the complete policy and version as deployment operator |
| /sessions/revoke | POST to revoke all other sessions as deployment operator |
| /snapshots/{id}/conversations | GET personal history or POST a new [assistant conversation](ASSISTANT.md) |
| /snapshots/{id}/conversations/{cid} | GET recent turns, PATCH title or DELETE the thread |
| /snapshots/{id}/conversations/{cid}/turns | POST for streaming NDJSON evidence and cited statements |
| /git | POST repository and optional ref for GitHub acquisition |
| /snapshots/{id}/chunks | GET filtered structural metadata |
| /snapshots/{id}/symbols | POST distributed navigation query |
| /snapshots | GET list or POST raw archive with name and revision query parameters |
| /snapshots/{id} | GET completed inventory and records or DELETE snapshot |
| /snapshots/{id}/cancel | POST cancellation |
| /snapshots/{id}/records | POST SARIF or knowledge JSON |
| /snapshots/{id}/findings | GET filtered findings and evidence |
| /snapshots/{id}/findings/compare | GET comparison with baseline snapshot ID |
| /snapshots/{id}/review/{key} | POST status, note and optional context and previous_id |
| /snapshots/{id}/search | POST query and mode |
| /snapshots/{id}/history | GET recent traces |
| /services | GET authenticated connectivity snapshot and distributed worker replies |
| /snapshots/{id}/report/{fmt} | GET preview, json, html, md, pdf, sarif or cdx. POST a non-preview format to save |
| /snapshots/{id}/reports | GET retained report metadata |
| /snapshots/{id}/reports/{reportId} | GET saved bytes or DELETE as workspace administrator |

### Dashboard and graph

Overview counts repository names across the workspace. The cross-repository chart and its finding total use the latest completed snapshot ID per name. Branches with the same repository name share this grouping. Choose a repository to switch snapshots. The active filter applies to the snapshot charts. Select a bar or its text button for individual results. Multiple CWE tags can count the same finding in several categories. Locked advisory rows may duplicate a package across feeds.

The database indicator and recent jobs provide separate signals. Check service connectivity requests a point-in-time response from configured infrastructure. Distributed mode includes Redis, Celery worker replies, Qdrant and Neo4j. An index configuration match only compares recorded configuration identifiers. It cannot establish freshness, model availability or retrieval quality.

Graph builds a local Cytoscape view from the selected inventory, imported records and advisory review. Search by name or path, select a node type and relationship, then recenter on a neighbor or expand up to four hops in either direction. Arrows show recorded direction. The search picker shows the first 100 matches. Projection stops at 50,000 nodes or 80,000 edges. Each view displays up to 80 nodes and 160 edges. The browser graph is separate from Neo4j retrieval. See [parser coverage](INGESTION.md).

See [research controls and trace exports](RESEARCH.md) for retrieval experiments and private JSON or CSV downloads.

See [background jobs and monitoring](OPERATIONS.md) for resource profiles, queue controls, readiness and operator exports.

### Report retention

Reports previews up to 400 assessment entries. The preview summarizes content and does not reproduce format-specific pagination. Direct downloads regenerate from the current data. Reviewers and admins can save a copy in the local database. The distributed console queues saves and displays progress. SQLite saves directly. Each save retains the ten newest copies per snapshot, automatically removing older ones. The 16 MiB limit applies per saved copy. Downloads check the stored SHA-256 digest. Users with repository access can read history. Admins can delete individual copies. Snapshot deletion cascades to its saved reports. See [finding filters](FINDINGS.md).

```mermaid
flowchart LR
 Browser --> FastAPI
 FastAPI --> Queue --> Parser
 Parser --> Inventory --> SQLite
 FastAPI --> SQLite
 SQLite --> Retrieval --> ReportsUI[Evidence view]
 Retrieval -. optional .-> Ollama
 SQLite --> Exports
```

```mermaid
erDiagram
 SNAPSHOT ||--o{ RECORD : contains
 RECORD ||--o{ REVIEW : receives
 SNAPSHOT ||--o{ TRACE : scopes
```

# Implementation completion report

**Partial defensive review platform. No independent testing or benchmarking.**

| Area | Implemented | Limitations |
|---|---|---|
| Dashboard | Next.js static export, Recharts drill-downs, repository switching, synchronization status, job activity and on-demand service connectivity | No Monaco or light theme |
| Graph | Cytoscape search, relationship filters, text connections, bounded neighborhood traversal, inventory, syntactic calls, findings and advisory links | Browser projection, no runtime resolution or impact inference |
| Metadata | PostgreSQL 17, Psycopg 3.2.9 connection pools, ordered SQL migrations, SQLite fallback | No automatic data transfer, SQLAlchemy or Alembic |
| Jobs | Celery 5.7.0, Redis 7.4 broker, PostgreSQL job generations, cancellation, limited retry, scheduler, SSE, counters and request timing | PostgreSQL transition history and queued reports, synchronous queries and initial evidence import |
| Ingestion | GitHub API commit pinning and sync, optional repository-specific token, browser folder picker, ZIP, TAR and gzip TAR | No general Git transports, submodules or scheduled synchronization |
| Structure | Tree-sitter 0.25.2 with ten pinned language grammars, declaration groups, content hashes, nested spans, metadata search and incremental file reuse | Partial grammar coverage, no retained source bodies, resolved call graph or code-content embeddings |
| Navigation | Snapshot change summaries and a separate Qdrant symbol index with baseline vector reuse | Dense labels opt in. Search is restricted to structural metadata |
| Inventory | Partial npm, Yarn, pnpm, Python, Cargo, Composer, Go, Maven, Gradle and NuGet support, normalized dependency chunks and CycloneDX export | No complete transitive resolution or universal range support |
| Evidence | [SARIF provenance, package and span checks, overlap links, scoring, review history, conditional guidance, local diff export and snapshot comparison](FINDINGS.md) | No automated discovery, exploit verification, CVSS assignment, automatic patch application or proof of remediation |
| Knowledge | Operator-supplied reference documents, Qdrant 1.15.4 sparse and optional dense vectors, Neo4j 5.26 literal file and reference relationships | No source-level impact analysis |
| Advisory catalog | Scheduled GitHub, NVD, KEV, OSV watchlist, CWE directory and ASVS 5.0.0 updates. Search, offline import, source metadata, history and snapshot copies | Opt-in, bounded modification windows. CWE links only. No full OSV mirror, live OWASP Top 10, CERT or framework-specific connectors |
| Dependency review | Local lock and declaration matching, selected npm, Python and OSV comparisons, patch references, KEV links, npm relationship metadata, export | Published associations only, limited ecosystem semantics and no installation or exploitability verification |
| [Research](RESEARCH.md) | Case and experiment IDs, retrieval stage controls, history isolation, candidate and citation metadata, cache timing and paginated JSON/CSV downloads | No independent labels, automated evaluation or per-query GPU accounting. Earlier traces may lack fields |
| Retrieval | Seven modes over imported records, rank fusion, two-hop graph lookup, optional BGE inference, bounded adaptive correction, structured Ollama summaries, citation checks and JSON traces | No general contradiction detection or independent validation of statements |
| [Assistant](ASSISTANT.md) | Streaming evidence and cited statements, account history, finding threads, prior questions, local source previews, graph links and context inspection | Statement-level streaming, bounded history, no arbitrary provider endpoints or full repository reasoning |
| Settings | Versioned deployment policy, local model defaults, retrieval controls, session revocation, import and context limits | Single API process, provider infrastructure and credentials remain deployment-managed |
| Access | [Named accounts, workspace and repository grants, Argon2id, revocable sessions, rate limits and security events](ACCESS.md) | Shared infrastructure and public catalog, one API process |
| Reporting | Filtered assessment preview, executive summaries, evidence locations, JSON, Markdown, HTML, PDF, SARIF and CycloneDX, retained report history | Distributed save queue, synchronous previews and SQLite saves, no schema certification or source excerpts |

See [stack details](STACK.md) for service boundaries, optional CPU and GPU configuration, retention and recovery. The base profile avoids a model requirement. Each application service is capped at 1536 MiB. Optional model containers have separate limits. The original SQLite mode remains available for smaller deployments.

## Implementation checks

Used Node 24.21.0, Python 3.12.10 and Docker CLI 29.6.1. Inspected peer requirements, installed pinned frontend dependencies and produced a lockfile. Compiled the Next.js production export and Python sources. Resolved requirements.txt in a clean pip dry run. Parsed base, CPU and GPU Compose configurations with temporary configuration values. Python transitive dependencies and image digests remain unlocked.

The [ingestion guide](INGESTION.md) records the added limits, environment settings, API routes and manual checks. Windows package resolution and Linux x86-64 wheel availability for the pinned parser packages were checked using pip dry runs. The new SQLite and PostgreSQL migrations were not executed. No GitHub repository was fetched and the language grammars were not run.

No tests, benchmarks, target scans, live database migrations, application startup, browser evaluation, container builds, image pulls or model inference were performed in this update. Service tags, platform compatibility, BGE model loading and all runtime paths need independent verification.

### Advisory update

See [advisory operations](ADVISORIES.md). Added packaging 26.3 and semantic-version 2.10.0. Checked clean pip resolution, Python compilation and formatting, the Next.js production build and parsing of the three Compose profiles. Feed adapters, database migrations, Celery execution, comparison logic, browser behavior, exports and live interoperability remain untested. No project feeds were activated and no user repository was analyzed.

## Finding review milestone

The Next.js production build, standalone JavaScript syntax check, Python compilation, Black check and base, BGE and GPU Compose configuration checks completed. The SQLite 005 and PostgreSQL 006 migrations, live review workflow, advisory matching and patch behavior remain unverified. No tests or benchmarks were run.

## Reporting and visualization milestone

Next.js production compilation and static export, Python compilation and Black checks completed. npm listed the requested visualization libraries and three extraneous local packages. No tests, benchmarks, migrations, live service probes or browser evaluations were run. SQLite migration 006 and PostgreSQL migration 007 create the archive on initialization.

Recommended owner checks, not executed here

1. Compare dashboard counts with imported results across two revisions. Inspect active filters, multiple CWE tags, empty states and repository switching.
2. Compare graph paths, syntactic calls and manifest relationships against the original revision. Check keyboard navigation through the text connections and narrow-screen layout.
3. Compare filtered previews and exports. Save an assessment, change a review and compare the retained digest with the original download of that saved copy. Check role restrictions, retention and snapshot deletion in an isolated workspace.
4. Compare service replies with deployment status and job timestamps. Record observed limitations separately from the configured retrieval modes.

## Assistant and settings milestone

Python compilation, Black checks, Next.js production compilation and static export, and base, BGE and GPU Compose configuration checks completed. No tests, live model requests, migrations, browser evaluations or benchmarks were performed. See [owner checks](ASSISTANT.md#api-and-independent-checks).

## Access management milestone

Python compilation, Black, JavaScript syntax, Next.js production export and base, BGE and GPU Compose configuration checks completed. SQLite 008 and PostgreSQL 009 migrations, authorization flows, service integrations and browser behavior have not been executed. No independent tests or benchmarks were run. See the [owner verification plan](ACCESS.md#owner-verification-plan).

## Authentication, HTTPS and row-level security

[Deployment guide](HARDENING.md). Added encrypted TOTP enrollment and recovery codes, optional HTTPS with manual certificate rotation, restricted PostgreSQL runtime roles and forced row policies. SQLite uses application authorization. The base HTTP profile remains available. Certificate renewal and trust installation are manual.

Dependency dry run, Python compilation, Black checks, standalone JavaScript syntax, Next.js production export and five Compose combinations completed. No keys were generated, migrations applied, application services launched or live MFA, TLS or database checks performed. No tests or benchmarks were run.

## Independent evaluation guide

1. Use disposable local storage and authorized sanitized material. Record versions, model identifiers, hardware, configuration, archive digests and label provenance.
2. Check role boundaries, deletion, interruption recovery, archive rejection and UI behavior at desktop and mobile sizes. Compare inventory with a manually prepared manifest.
3. Compare imported locations, review history and file relationships against original records. Validate exported formats with independent readers. Check redaction and PDF character coverage.
4. Freeze the corpus and independently label relevant record keys for each question before comparing modes. Hold out evaluation repositories and avoid near-duplicate leakage. Save JSON traces, record failed requests separately and compare ranking quality at a fixed cutoff. Have independent reviewers assess citation support and uncertainty.
5. Measure latency and memory separately for cold and warm runs. Do not attribute upstream scanner accuracy to the console. No evaluation results are included.

6. Validate the PostgreSQL initialization and restart path on disposable volumes. Check worker interruption, repeated imports, model revision changes and eventual graph and vector deletion. Confirm that snapshot filters hold across overlapping record keys and review traces.

## Background processing and monitoring

[Operations](OPERATIONS.md) covers job history, cancellation, report queues, resource profiles, bounded caches and operator exports. Python compilation, Black, JavaScript syntax, Next.js production build and Compose configuration checks completed. Migrations, runtime integration, failure recovery and performance remain unverified under the testing exclusion.

# Retrieval instrumentation

## Collecting comparable traces

In Assistant, select Search evidence and open Research controls. Use a distinct experiment ID per configuration and reuse a case ID for the same independently prepared question. Choose Ignore prior questions to isolate a turn, and Evidence only to skip generation. Keep the snapshot, review state, evidence type, model weights and context budget fixed when comparing one change. Record the application commit and hardware separately.

The direct POST /api/v1/snapshots/{id}/search and conversation turn endpoints accept optional experiment_id and case_id strings. Each takes 1–48 ASCII letters, digits, dots, underscores or hyphens, starting with a letter or digit. Use opaque codes. These values are exported verbatim. The turn endpoint also accepts use_history (default true). An isolated turn is still stored and may be used by later turns.

The disabled array removes stages from the chosen mode. Omitted stages follow the existing workspace and model settings. Controls cannot enable unavailable providers or bypass evidence and citation safeguards. At least one usable search channel must remain. Direct finding, priority, dependency and change views use separate selection rules.

| Mode | Selection before overrides |
| --- | --- |
| sparse | Lexical only |
| dense | Embedding only, requires an encoder |
| hybrid | Reciprocal rank fusion of lexical and embedding results |
| graph | Available search channels and related records |
| reranked | Available channels followed by cross-encoder or term coverage ranking |
| adaptive | Select strategy by question complexity and encoder availability, with bounded additional lookups, reranking and evidence weighting |
| corrective | Adaptive selection with an additional low-result correction condition and graph expansion when possible |

All profiles accept sparse, dense and graph in disabled. PostgreSQL also accepts decompose (question splitting), correct (retry and identifier matching), rerank and boost (source and review weighting). The last three modes require the distributed profile. Skipping a stage absent from the mode has no effect. SQLite uses shared file paths for graph expansion. Distributed search uses indexed evidence relationships. The controls apply to retrieval over imported records, not the ingestion or indexing pipelines.

## Export contract

Open Assistant → Snapshot retrieval history and index → Research exports. Download successive pages in the same format. Start over resets pagination. The separate full export includes private text from up to 50 recent traces.

GET /api/v1/snapshots/{id}/history/export?fmt=json&limit=50 returns the signed-in actor's stored traces for one accessible snapshot. Both standalone queries and completed conversation turns are eligible. Use normal console authentication. The limit is 1–100. Results are newest first. Pass the opaque decimal X-Next-Before value as before on the subsequent request without converting it to a JavaScript number. Stop when the header is absent. X-Trace-Count is the returned page size. Concurrent deletions may remove rows during export. Export files are independent copies and must be managed separately.

JSON contains export_version, next_before and traces. CSV (fmt=csv) contains one row per trace including empty results. Decode arrays and objects as JSON within CSV cells. Missing values are null or empty cells. Formula-like scalar text is prefixed with an apostrophe in CSV. Prefer JSON for exact scalar values. Earlier traces have no backfilled measurements.

| Field group | Interpretation |
| --- | --- |
| id, created, experiment_id, case_id | Unique request ID, database insertion time in UTC and optional owner-assigned grouping keys |
| snapshot_digest, corpus_sha256, corpus_size | Archive digest and a fingerprint of sorted imported record keys, review status, priority and risk points in scope. Direct views can additionally depend on inventory and catalog state |
| profile, mode, strategy, disabled, kind | Storage profile, requested mode, selected strategy, omitted stages and record scope |
| model, embedding, model_revision, index, generation, min_cosine, reranker, rerank_weight | Configured model names, deployment revision label and retrieval configuration. Preserve exact local weight digests separately |
| signals | Ordered channel results with record keys and raw scores. Distributed lookups include an ordinal, query cache hit flag and elapsed milliseconds including lookup overhead |
| candidates | Up to 24 ranked imported records before context selection, with available fusion, rerank and final scores. Scores are ranking signals, not probabilities |
| graph_seeds, graph_limit, related_keys, expanded, corrections | Graph inputs, traversal limit, in-scope neighbors, expansion count before scope filtering and corrective passes where applicable |
| hits, citations | Context records in one-based rank order with available record keys, provenance metadata and excerpt digests. Each claim's citation array refers to hit ranks. Direct inventory and catalog entries may have no record key |
| characters, budget, history_enabled, history_characters | Selected evidence length, requested character budget and prior-question usage. Character counts are distinct from token counts |
| retrieval_ms, rerank_ms, inference_ms, ms, token_usage | Recorded stage and overall elapsed times and provider-reported counts when available. Streaming includes time between generator resumptions. Stage times need not sum to total |
| container_working_set_ratio | Optional point sample of the API cgroup working set relative to its memory limit. It cannot attribute resource usage to a single request |
| abstained | Whether the trace recorded an inconclusive reason, when recorded. An evidence-only request can omit an answer by design |

Metadata exports omit questions, evidence text, source paths, claim text and answers. Identifiers, fingerprints, model names and labels can still link records across files. Restrict access accordingly. Detailed records remain in private history. Conversation deletion removes associated turns and snapshot deletion removes its traces.

## Independent evaluation plan

1. Freeze a labeled corpus and hold out evaluation repositories. Maintain a private mapping from case IDs to questions and independently judged relevant record keys. Keep reviewed negatives separate from unjudged records.
2. Record provider revisions, hardware, cache settings, graph configuration, catalog state, policy and [operations metrics](OPERATIONS.md). Separate cached and uncached queries. Capture failed or interrupted requests separately because they may have no stored trace.
3. Decide whether to evaluate candidate ordering or delivered context before choosing a cutoff. Retain zero-hit cases. Use independent binary or graded judgments for Recall@K, reciprocal rank and nDCG. Preserve ties and document handling of cases with no relevant records.
4. For classification, define the unit, positive decision rule and negative population before deriving precision, recall, F1 or false-positive rate. Reviewer workflow labels and ranking scores alone do not establish ground truth.
5. For citation support and hallucination review, use protected full traces keyed by id. Have independent reviewers compare each claim with cited excerpts and record disagreements and abstentions. Citation presence alone cannot establish factual support.

No accuracy metrics or benchmark results are generated by the export.

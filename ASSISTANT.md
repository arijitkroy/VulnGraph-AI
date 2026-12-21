# Assistant and workspace settings

Use the Next.js console for conversation management. Choose a completed snapshot in the header. Open Assistant for a new conversation, or expand a finding and choose **Discuss in Assistant**. A conversation stays attached to one snapshot and optionally one finding. Choose New to change that scope.

## Selecting context

- Search evidence ranks imported records using the selected retrieval mode. Distributed search requires the current index job to have completed. See [retrieval configuration](STACK.md#retrieval-protocol).
- A finding discussion uses the cited record, review state, internal score components and recorded guidance.
- High priority selects up to six active High or Critical findings ordered by internal score.
- Locked matches selects up to six local advisory matches. The same dependency can appear under different sources. No installed state or applicability is inferred.
- Inventory changes describes the recorded ingestion baseline and samples up to fifteen paths per change type. No baseline means no comparison evidence.

The last four selections use direct records. Only Search evidence uses the ranking controls. Choose Evidence only to omit generation. The console can display a matching UTF-8 source file's reported lines after a browser-side digest check. Local snippets are excluded from model prompts, history and exports. Finding citations can open the corresponding graph node. Enclosing declarations describe indexed spans and provide no runtime impact evidence.

See [research controls and trace exports](RESEARCH.md) for isolated turns, stage selection and actor-scoped metadata downloads.

## Local generation and history

Set CHAT_MODEL to a locally installed Ollama model. CHAT_MODELS optionally adds a comma-separated list of model names to the selector. Use only offline models and disable cloud forwarding. The console does not download weights. Restart the API after changing deployment variables. The default can be updated in Settings. Selecting Evidence only as a default still allows a user to choose a listed model. Remove both deployment variables and restart to disable generation.

New turns stream evidence and then up to four complete statements. Each statement must parse as a JSON object with a summary and one-based integer citations. The server checks citation bounds and looks for recognized CVE, GHSA and CWE identifiers in the cited text. Check the underlying record before relying on a statement. Unsupported output or missing evidence can leave a turn inconclusive. The original single-query endpoint uses its own structured response format.

Up to eight previous questions can be carried forward, within one quarter of the selected character budget. Short searches append up to 160 characters from the previous question. Previous model answers are excluded. The remaining budget controls evidence text. Prompt instructions, the current question, metadata and serialization overhead are additional. This character limit cannot guarantee that a particular model's token window will fit.

History belongs to a snapshot and an account. The console shows and exports the latest 50 turns per thread, newest first in the display. Older turns remain stored until the thread or snapshot is deleted. A turn is committed after generation. Stopping a stream can race with completion. Reload the thread before retrying. Parallel edits use a version check to prevent overwriting another turn. Exported JSON includes retrieved text, ranking metadata when available and prior questions.

## Administration

The deployment operator saves one versioned policy for every workspace. Use one API process because active sessions and effective policy are held in process memory. SQLite migration 007 and PostgreSQL migration 008 add the policy and conversation storage. Back up the database before deployment.

- The deployment label is independent of workspace IDs. The archive cap applies to new repository inputs after upload or download. The transport ceiling remains 8,000,000 bytes. The SARIF control affects new imports.
- The context limit is bounded by CONTEXT_CHARS. Disabling evidence query embeddings removes dense and hybrid modes and omits dense ranking in other evidence searches. Index creation, symbol navigation, local reranking and model generation are configured separately.
- Embedding weights, endpoints, deployment credentials and index revisions remain deployment-managed. Follow the [stack guide](STACK.md) when changing them.
- [Named accounts](ACCESS.md) have their own password hashes. Disabling either role revokes its active sessions. The deployment operator can revoke all other sessions. Session duration ranges from five to sixty minutes. A reduction caps remaining lifetimes, and increases apply to new sessions.

## API and independent checks

Use the authentication and write headers in [README](README.md). Under /api/v1/snapshots/{id}/conversations use GET to list and POST with title and optional finding key to create. Append /{conversationId} for GET, PATCH with title, or DELETE. POST /{conversationId}/turns with query, version, mode, model, context_chars, kind and topic. Model can be an empty string. Topics are search, priority, changes and dependencies. Read newline-delimited JSON events in order. Only done confirms persistence. Handle error events even after HTTP 200.

Recommended owner checks, not executed here

1. Compare thread visibility across roles and revisions. Verify concurrent sends and deletion behavior with two sessions.
2. Compare cited paths, line spans, identifiers, score factors and prior questions with the selected records. Inspect truncated contexts and absent baselines.
3. Compare evidence-only output with a local model. Check malformed responses, interruptions, missing models and unsupported citations separately.
4. Confirm policy persistence after restart, stale-save rejection, access revocation, query embedding controls and archive caps on an isolated deployment.

# Operating boundary

Use only on a trusted local machine with authorized, sanitized inputs. Do not expose the service through a public listener or proxy. [Named accounts and workspace grants](ACCESS.md) provide application-level isolation. The deployment operator has access across workspaces. See [MFA, TLS and PostgreSQL row policies](HARDENING.md). HTTPS requires the TLS profile. SQLite relies on application authorization.

Argon2id hashes generated per the README stay outside version control. Protect .env, process configuration, backups and exports. Bearer tokens live in page memory and expire after 5–60 minutes, defaulting to one hour. Restart to revoke all sessions. Login allows eight attempts per workspace and username and 60 globally per minute. Authenticated requests are limited to 300 per workspace and username per minute. Password changes allow five attempts per minute. Limits and active sessions are process-local.

Conversation history is scoped to username and snapshot. Anyone sharing a deployment login also shares its history. Avoid secrets in questions and titles. Prior questions and evidence can be sent to the configured local model and persisted in traces. A citation check cannot establish factual support. Review [assistant retention and access boundaries](ASSISTANT.md) before enabling chat.

The parser reads archive entries in memory without extraction or executing repository scripts. It runs in a separate process with a 45-second timeout. Linux limits parser address space to 512 MiB and CPU time to 30 seconds. The process shares filesystem privileges with the API. This is insufficient isolation for hostile uploads.

In distributed mode PostgreSQL temporarily stores the complete archive as a job payload. Pending or interrupted work can retain it until processing completes, fails permanently or is cancelled. Redis transports workspace slugs, task identifiers and generation numbers. The parser has the worker's filesystem privileges. Neither deployment is a sandbox for adversarial inputs.

Treat source paths, hashes, term vectors, inferred model output, review decisions and logs as sensitive. Pattern redaction is incomplete. Remove secrets before importing records. Local inference can receive queries and imported text. Only use trusted, offline providers. The distributed citation checks do not establish factual correctness.

Most stored content is unencrypted at application level. MFA seeds use Fernet encryption and recovery codes are stored as hashes. Admin deletion cascades to records, decisions and traces. Distributed graph and vector removal happens asynchronously and may require retry. Verify job status before considering cleanup complete. Backups, database pages, write-ahead logs and downloaded copies may retain deleted information. Encrypt volumes, keep .env private and restrict Docker access. Report problems privately with sanitized diagnostics.

Use a read-only token limited to the configured GitHub repository. Keep it out of request bodies, repository URLs and commits. Server-side ignore rules do not prevent transmission of files from the local folder picker. Review the selection before upload. Paths and symbol names may be sensitive. Set EMBED_SYMBOLS only when the local encoder is authorized to process them.

Advisory feeds are opt-in. Public providers receive standard network request metadata and configured watchlist identifiers. Keep watchlists public and non-sensitive. Package comparisons use local data. All workspace accounts can see catalog content. Offline imports and external links are untrusted. Never import private credentials or confidential material as public references. Catalog records survive snapshot deletion. Snapshot excerpts can outlive changes to their upstream record.

## Imported findings and local proposals

Saved reports may preserve earlier review decisions, catalog metadata, identifiers, call names and sensitive paths. The archive shares the database access boundary and backup retention. All accounts granted the corresponding repository can download it. A stored digest detects accidental changes but does not authenticate the report against a database writer.

Treat scanner messages, rule guidance and suggested edits as untrusted. A digest match establishes consistency with indexed bytes. Anyone with access to that digest can repeat it. Independently review the revision and evidence before recording a decision. Keep secrets out of rationale fields and inspect downloaded patches for sensitive source and surrounding context before sharing. No patch is automatically applied or verified.

[Operational monitoring](OPERATIONS.md) exposes process-wide aggregates to deployment operators. Treat cached vectors, ranked identifiers, retained job transitions and monitoring logs as sensitive metadata. Restart API and worker processes to evict memory caches immediately.

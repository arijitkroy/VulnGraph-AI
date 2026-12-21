# Accounts and workspace boundaries

## Upgrade and sign in

Back up the SQL database, index volumes and deployment configuration together. Stop older API and worker processes before upgrading. Follow the [upgrade guide](HARDENING.md) for SQLite migration 009 or PostgreSQL migrations through 011 before allowing workers to process jobs. Keep one API process. Revert using a consistent backup and matching application release.

Existing snapshots, jobs, conversations and derived index keys retain the local workspace. Sign in with workspace ID **local**, username **admin** and the existing deployment password. The optional reviewer and viewer deployment accounts continue to work only in local. Their existing conversations remain accessible through those shared logins. Prefer named users for individual attribution.

1. In Next.js Settings, create a workspace with a unique ID. IDs and usernames start with a lowercase letter and accept lowercase letters, digits, hyphens and underscores up to 48 characters.
2. Sign out, then sign in as admin with the new workspace ID. A session cannot switch its workspace.
3. Under Accounts create a named user with a 15–256 character password. Transfer it privately. The new user can change it in Settings. The names admin, reviewer and viewer are reserved.
4. Select exact repository names or explicitly grant all existing and future repositories. An empty list allows no repositories. Names are case-sensitive and apply across revisions and import types. Reusing a name also reuses its grants. Keep unrelated repositories under distinct names.
5. Disable accounts to retire them. Names stay reserved to preserve review attribution. Changes to role, access, enabled status or password reset revoke the account's sessions. Self-service password changes retain the current session. In-flight requests can still finish.

## Authority

| Identity | Access |
| --- | --- |
| Deployment operator (admin) | Sign in to any existing workspace, create workspaces, appoint administrators, configure global settings and feeds, use the configured private GitHub credential, inspect metrics and revoke all other sessions |
| Named workspace administrator | All workspace repositories, imports, reindexing, cancellation, deletion, audit history, managing non-admin accounts and their sessions, pinning public advisories |
| Reviewer | Granted repositories, finding decisions, saving exports and viewer capabilities |
| Viewer | Granted repository data, search, personal conversations and downloads, including saved reports for those repositories |

The deployment operator also has workspace administrator permissions in the selected workspace. Users can list their own sessions and revoke other logins. Session IDs displayed in Settings are separate from bearer tokens. A role disabled in deployment policy is disabled in every workspace.

Repository checks use the authenticated workspace and grants in SQL before serving snapshot routes. Snapshot listing, earlier comparison baselines and job visibility are scoped separately. Worker jobs retain the workspace for asynchronous purge after deletion. Qdrant payloads and Neo4j nodes use workspace and snapshot ID together. Snapshot IDs remain globally allocated and are not secrets.

This is logical isolation in one trusted deployment. Database credentials, machines, advisory catalog, feed status, model configuration, service connectivity, queues and capacity are shared. Protect service ports and backups. Use separate deployments for independent trust domains. PostgreSQL adds row-level policies. HTTPS and mandatory TOTP enrollment are configurable. No external identity provider or tamper-proof audit store is included.

## API

Use the authenticated API conventions in [README](README.md). Login accepts workspace, username, password and a code when enrolled. Legacy role and password requests default to local. All other routes use the workspace bound to the token.

| Route under /api/v1 | Operation |
| --- | --- |
| /workspaces | GET list or POST with slug as operator |
| /users | GET directory or POST username, password, role, enabled and repositories |
| /users/{username} | PUT version, role, enabled and repositories, optionally password for a reset |
| /password | POST current and password for a named account |
| /sessions | GET visible logins and remaining lifetime |
| /sessions/{id} | DELETE another visible session |
| /audit | GET latest 100 workspace events, optionally before an integer event ID |

The repositories field accepts null for unrestricted access or up to 100 exact names. Administrators require null. Account updates use the version from the directory. Reload after a conflict.

Security events record account lifecycle changes, login outcomes for known workspaces, authenticated writes, denied API responses reaching the route layer and report downloads. Events omit request bodies, tokens and query strings. Request events record HTTP status at response start. They cannot prove stream completion. Pre-routing rejections and infrastructure failures may leave gaps. Events persist independently of deleted snapshots and require operator-managed retention.

## Owner verification plan

These checks have not been executed. Use an isolated deployment and authorized records.

- Compare two workspaces containing identical repository names and revisions. Inspect visible inventories, job events, search results, graph records, report downloads and baseline selection for each identity.
- Check empty, selected and unrestricted grants across existing and future revisions. Confirm that removing grants revokes sessions and that direct snapshot and report requests respect the new grants.
- Compare conversation visibility for separate accounts with the same role. Check historical attribution, disabled accounts, concurrent version conflicts, password rotation and selective session revocation.
- Review audit entries and deployment logs for sensitive content. Inspect index namespaces after deletion and retry. Verify restoration using a consistent backup before relying on the deployment.

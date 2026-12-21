# Deployment hardening

The API remains a single-process private service. PostgreSQL deployments use row policies. HTTPS and mandatory second factors require explicit configuration. These changes have not been independently tested.

## Existing deployment

1. Before upgrading, stop the old deployment using its original Compose configuration. Preserve its volumes, database, TLS files and private environment file together. Never run old workers against the new schema.
2. Install the updated requirements into the project virtual environment. For existing Compose installations run the following from the repository root. The helper appends missing API_DB_PASSWORD, WORKER_DB_PASSWORD and MFA_KEY entries without printing them. Remove empty entries or resolve duplicates first. New installations use scripts/configure.py instead.

   ```powershell
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   .\.venv\Scripts\python.exe scripts/upgrade_secrets.py
   ```
3. Restrict access to .env. Preserve DB_PASSWORD and POSTGRES_ROOT_PASSWORD for existing volumes. Use separate random credentials. Never replace MFA_KEY when existing factors depend on it. Native SQLite deployments use process variables instead of Compose environment files.
4. Choose the HTTPS profile below or use the [loopback deployment](STACK.md). Compose runs provision, then migrate, before the API and workers. Check both one-shot services for successful completion before relying on the deployment. The API refuses a missing PostgreSQL migration or an unrestricted login.
5. For rollback, stop the new services and restore the matching backed-up release, secrets, database and index volumes. Do not run an earlier API against the new schema.

## HTTPS lifecycle

The TLS profile replaces the console listener on port 8080. It does not leave a second HTTP listener. Use 127.0.0.1 for the browser and health check. The base profile still uses HTTP. Traffic between the other Compose services is outside this profile.

For local use the following owner-operated commands create a new 90-day self-signed certificate and private key, inspect the pair, then start the HTTPS deployment. The issue command refuses to overwrite a directory.

```powershell
.\.venv\Scripts\python.exe -m backend.tls issue --directory tls/current
.\.venv\Scripts\python.exe -m backend.tls inspect --directory tls/current
docker compose -f compose.yaml -f compose.tls.yaml up --build -d
```

For native operation use the same environment as the SQLite guide and replace the Uvicorn command with `python -m backend.tls serve`. For additional model profiles include their Compose files before compose.tls.yaml. Use the same file set for subsequent operations.

Use a certificate trusted by the client. For a private CA supply chain.pem with the server certificate first, key.pem containing the matching unencrypted private key and trust.pem with the CA material for the health check. Include the 127.0.0.1 IP subject alternative name. For local self-signed use, verify the displayed SHA-256 fingerprint independently before configuring client trust. Never distribute key.pem or disable certificate verification. On Linux ensure UID 10001 can traverse the read-only bind mount and read its files without granting broad access. Protect Windows key files with filesystem ACLs.

Settings displays the startup certificate fingerprint, issuer and expiration with a 14-day warning. To rotate, prepare a new directory, inspect it, update TLS_DIRECTORY in .env, and recreate the console with the same Compose files. Retain the old directory for rollback until the new certificate and client trust have been checked. Rotation requires restart and signs users out. There is no automatic CA renewal or browser trust installation.

## MFA

Configure a persistent [Fernet key](https://cryptography.io/en/latest/fernet/) on the API. New Compose configurations generate one. Store a separate protected backup outside the database. For a fresh native installation generate it once with the cryptography library and persist it in a private secret store. Changing the key can make existing authenticators unusable.

Use Next.js Settings → Authenticator app. Re-enter the password, enter the displayed setup key into a [TOTP authenticator](https://pyauth.github.io/pyotp/) and submit a six-digit code within five minutes. Store the eight single-use recovery codes privately. Enrollment revokes existing sessions. Wait for a fresh code before signing in. The server accepts adjacent 30-second time steps and rejects previously consumed or older steps. Keep device clocks synchronized.

Enrolled accounts always require the password and a fresh authenticator or recovery code. A named account has a separate factor per workspace. The deployment admin has one factor for all workspaces. The original HTML console supports sign-in with codes. Enrollment and removal use Next.js. Removing a factor requires the current password and a fresh second factor and signs out all sessions for that identity. To replace a lost device, reserve a second recovery code for removal after signing in.

Set MFA_REQUIRED=1 to restrict unenrolled accounts to a five-minute enrollment session. Enroll the operator first over a trusted connection. The first enrollment depends on control of the initial password. Protect the initial handoff. Resetting passwords does not reset factors. There is no administrative bypass for lost factors. Back up the key and recovery codes before requiring enrollment.

Under /api/v1, login accepts the optional code field. GET /mfa returns status and remaining recovery count. POST /mfa/start accepts password, POST /mfa/confirm accepts enrollment and code, and POST /mfa/disable accepts password and code. Treat the setup key, enrollment token and response containing recovery codes as secrets.

## PostgreSQL isolation

The provision service creates or updates restricted vg_console and vg_worker logins using a privileged one-shot process. The vulngraph schema owner applies migrations separately. Runtime containers do not receive the owner password. The API uses vg_console. Background processing uses vg_worker and has no grants on accounts, factors, or personal history. Migration 013 grants the worker SELECT, INSERT and DELETE on scoped report archives for queued generation and retention.

PostgreSQL migrations 010 and 011 add factors and [forced row policies](https://www.postgresql.org/docs/17/ddl-rowsecurity.html) on twelve tables. Migrations 012 and 013 extend enforcement to job events and report jobs. SQLite migration 009 adds factors only. Each pooled PostgreSQL transaction sets workspace, actor, role, operator flag and repository grants using [transaction-local settings](https://www.postgresql.org/docs/17/functions-admin.html). Missing context denies snapshot access. Workers enumerate workspace IDs before dispatching scoped jobs. Purge jobs retain ownership after snapshot deletion. Metrics over protected tables reflect the current session's visibility.

The database trusts application-supplied context. Row policies help contain omitted query filters. They do not protect against a compromised application process or arbitrary SQL executed with its credentials. The public catalog, deployment preferences, model services, broker and infrastructure remain shared. Restrict access to the service network, database credentials, Docker daemon and backups.

## Owner checks, not executed

- On an isolated installation check migration order, runtime role privileges, empty context, restricted repository lists, same-name repositories in different workspaces and reuse of pooled connections. Inspect personal thread visibility and deleted snapshot cleanup.
- Verify TOTP enrollment, the restricted first login, replay rejection, recovery code consumption, session revocation and operator access across workspaces. Review event records for accidental secret exposure.
- Verify TLS chain trust, private key permissions, expiration warnings, versioned rotation, rollback and HTTPS health checks. Check that the TLS profile has no plaintext listener.

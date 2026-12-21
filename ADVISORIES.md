# Advisory catalog and dependency review

## Getting started

Use the [distributed deployment](STACK.md) for Celery scheduling. Rebuild the API, worker and scheduler together. The API applies schema migrations at startup. The Next.js **Advisories** page is available before importing a repository. The legacy static fallback has no advisory controls. SQLite supports the API, offline imports and manual refresh in a background thread.

The catalog starts empty. Network updates default to off. As admin, select **Sync now** for a specific source or enable its schedule. Check the run history for completion. A queued response only means the request was submitted. Pausing a schedule leaves an active download running. Every workspace can read the public deployment catalog. Only the deployment operator can import, synchronize or change schedules. Workspace admins can copy records into snapshot knowledge.

| Source | Contents and coverage |
|---|---|
| [GitHub Reviewed](https://docs.github.com/en/rest/security-advisories/global-advisories#list-global-security-advisories) | Updated reviewed advisories, including package constraints and first patched versions when supplied. Normalized from the [GitHub Advisory Database](https://github.com/github/advisory-database) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). |
| [NVD](https://nvd.nist.gov/developers/vulnerabilities) | Modification windows, CVE references, English descriptions, CWE and a published CVSS record where available. No CPE-to-package inference. |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Full catalog keyed by CVE with published action. Presence describes an advisory, not observed exploitation in this workspace. |
| [OSV](https://google.github.io/osv.dev/get-v1-vulns/) | Only the public IDs explicitly listed in OSV_WATCH_IDS. The watchlist is sent to OSV one ID at a time. |
| [MITRE CWE](https://cwe.mitre.org/data/downloads.html) | XML archive reference index, release version, identifier, deprecation state and official definition link. The full descriptions and examples are excluded. See [MITRE terms](https://cwe.mitre.org/about/termsofuse.html). |
| [OWASP ASVS](https://github.com/OWASP/ASVS/blob/master/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv) | English version 5.0.0 requirement rows normalized into IDs, headings and descriptions. Source links record the CSV revision. OWASP ASVS content remains under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). |

This product uses data from the NVD API but is not endorsed or certified by the NVD. The project MIT license applies to the application code. Preserve upstream attribution and license obligations for data and exports.

### Configuration

- FEED_INTERVAL_HOURS defaults to 6 and is bounded to 2–168 hours.
- FEED_LOOKBACK_DAYS defaults to 7 and is bounded to 1–365 days. It affects only the first GitHub and NVD checkpoints. Each successful refresh advances at most one day, oldest first, with a five-minute overlap. With the default settings, the first successful run can still be six days behind. Schedules catch up at five-minute intervals while substantially behind. Check the displayed time window before interpreting results. A modification window does not include all earlier published advisories.
- OSV_WATCH_IDS accepts up to 25 comma-separated public advisory IDs. Leave it blank to avoid OSV requests. Pause the schedule before clearing a list. A successful sync replaces the watched set, while simply clearing configuration does not purge stored records.

The scheduler looks for eligible sources each minute. Workers claim a per-source database lease. Manual requests have a two-minute cooldown after success. A failed refresh leaves previously committed records and checkpoints intact. The next attempt observes a cooldown, normally 30 minutes on failure or a bounded delay for rate limits. A worker interruption can leave a lease for up to 16 minutes. The next claim marks a prior running entry interrupted.

Downloads use fixed HTTPS endpoints, no repository credentials, no automatic redirects, bounded page sizes and limited retries. Each GitHub or NVD window allows 30 pages. A repeatedly failing import requires operator inspection of upstream format, availability and rate limits. The status view lists 30 runs. Stored history persists until database maintenance.

## Offline knowledge

Use **Import offline advisory JSON** with a file up to 8 MB containing one of these formats.

- A single [OSV record](https://ossf.github.io/osv-schema/) or a JSON object with an advisories array of OSV records.
- An NVD CVE API response with a vulnerabilities array.
- A documents array inside a JSON object. Each document needs identifier, title and modified (an ISO date or timestamp). Optional fields include aliases, description, published, withdrawn, cwes, references, severity, cvss, vector, remediation and affected. Each affected item needs ecosystem and name and may include constraint, fixed, versions and OSV ranges. Use this format for authorized standards and framework references.

Each batch accepts 1–1000 records. Uploaded records retain separate offline source labels and cannot replace feed-owned entries. Records are keyed by source and identifier. Aliases preserve overlap between publishers. Imported assertions have not been independently verified. Reimport a corrected document with a newer modified date to replace its stored revision.

**Copy to selected snapshot** saves a dated, length-limited excerpt for existing evidence retrieval. The original remains in the advisory catalog. The copied record is independent of subsequent updates and withdrawals. Check current records before relying on old excerpts. The distributed worker indexes the copy asynchronously.

## Interpreting patch review

Open **Dependencies** to compare the snapshot inventory with the local catalog. No package query is transmitted to a public service. Reports in JSON, HTML, Markdown and PDF include review information. CycloneDX remains an inventory export and SARIF remains a finding export.

- Package lookup uses the ecosystem and normalized name. Locks take precedence over declarations for the same package in the same directory. Checksum-only go.sum entries are excluded.
- Locked version matches and exact Python declaration matches are separate. A version match establishes an association with published metadata. It does not establish installation, runtime reachability, exploitation or patch compatibility.
- Comparisons use packaging for supported Python specifiers and semantic-version for npm ranges. Explicit version lists and simple OSV SEMVER intervals are supported. Other ranges, unpinned declarations and unsupported syntax can require manual review. Upgrade guidance is restricted to supplied patch metadata.
- New imports include explicit npm packages-map relationships. Root and nested declarations do not resolve every installed dependency path. Reimport older snapshots for this metadata.
- Separate publishers, package ranges and manifests can produce multiple rows for the same advisory. Row counts are associations. Results are bounded to 1,000 candidate documents, 24 MB of candidate bodies, 50,000 comparisons and 2,000 returned associations. A partial response sets truncated.
- Empty results cannot establish safety. Data may be missing, stale, outside the synchronized interval, withdrawn, unsupported or outside the watchlist. Offline provenance and coverage must be considered separately.

## REST operations

Prefix paths with /api/v1. Use the authentication and write headers in [README](README.md). Supported source keys are github, nvd, kev, osv, cwe and asvs.

| Method and path | Result |
|---|---|
| GET /advisories | Search with q, source, offset and limit up to 100 |
| GET /advisories/status | Counts, schedules, checkpoints and recent run outcomes |
| POST /advisories/{source}/sync | Request refresh |
| POST /advisories/{source}/schedule?enabled=true | Enable schedule, or pass false to pause |
| POST /advisories/import | Atomic offline batch |
| POST /snapshots/{id}/advisories/{source}/{identifier} | Save a dated excerpt |
| GET /snapshots/{id}/dependencies | Associations and current feed coverage |
| GET /metrics | Admin counters, schedule flags, failure flags and last successful refresh timestamps |

## Independent evaluation

On disposable storage, independently verify migration, duplicate imports, older and withdrawn records, paging, lease expiry, interrupted updates, network restrictions and schedule transitions. Compare version boundaries against independent labels, including prereleases, multiple installed versions and unresolved requirements. Inspect exported references and confirm a saved excerpt retains its original revision after an update. None of these runtime procedures were run during implementation.

# Reviewing imported findings

## Import and evidence

Choose the intended snapshot before importing sanitized [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html). The importer accepts a subset. Supply a ruleId, message.text and 1–32 physical locations per result. Use repository-relative artifactLocation.uri values and one-based region.startLine. End lines must fit the indexed file. Column checks cannot establish actual line widths from inventory metadata.

Each run can supply one versionControlProvenance entry with repositoryUri and revisionId. Optional run.properties fields repository, revision and archiveSha256 must match the snapshot. Include artifact SHA-256 hashes where available. A mismatch rejects the batch. Missing claims leave provenance incomplete. Confirm the scanner input independently.

Optional result.properties.vulngraphDependency requires manifest (relative URI), ecosystem, name and version matching an inventory record. A go.sum entry alone is insufficient. Published patch references require a matching locked version and a cited active package advisory. Confirm compatibility and check the upstream advisory before changing dependencies.

Exact duplicates are deduplicated. Overlapping reports from the same tool and rule on a path remain separate. CVE, GHSA and CWE references provide context. A citation alone does not establish applicability.

## Review and priority

Reviewers and administrators append decisions with a rationale. Supply previous_id to detect intervening reviews, using 0 for the first review. Evidence-supported decisions and applicable CVE selections require a matching primary file SHA-256. A recorded digest can be reused. It cannot prove that a human inspected the file.

The review-v1 score sums these points on a 0–100 scale. Unknown context contributes zero and remains visible. This internal queue priority has no CVSS or probability interpretation.

| Factor | Points |
| --- | --- |
| Scanner | none 0, note 8, warning 24, error 40 |
| Exposure | isolated 0, internal 7, external 14 |
| Criticality | standard 0, important 6, essential 12 |
| Reachability | reachable 10, otherwise 0 |
| Strongest evidence only | legacy 0, location 5, scanner archive or primary file digest 8, reviewer file digest 14 |
| Reviewer-selected applicable CVE | active CISA KEV entry 10 unless rejected by NVD |

RISK_THRESHOLDS defaults to 10,25,45,80. These inclusive lower bounds select Low, Medium, High and Critical. Lower scores are Informational. Configure four ascending integers in 1–100. The current score follows catalog and threshold changes. Review history preserves the assessment recorded at decision time.

## Remediation

Use the cited CWE guidance to assess possible causes, impact, compatibility and manual checks. In Next.js select the original local UTF-8 file for a digest check and proposed line replacement. The preview supports simple paths, files up to 512 KiB and spans up to 500 lines. Mixed and CR-only endings are unsupported. Optionally load a matching single replacement from a local scanner report. Inspect the proposed text and unified diff before download. Proposal text stays in the browser. A downloaded patch can contain confidential source. Export leaves both the repository and finding status unchanged.

## Queries

Under /api/v1/snapshots/{id}, GET findings accepts q, status, priority, cwe, active, offset and limit (up to 200). Active excludes Resolved, Dismissed and Accepted risk. GET report/{fmt} accepts scope=all, active or supported and a priority band or all. Filters apply to findings. CycloneDX covers inventory only.

GET findings/compare?baseline={earlier_id} compares groups from the same repository by normalized scanner, rule, path, range, message and dependency data. Moved lines, changed text or different scanner coverage can change group membership. Absence in a later import does not establish resolution.

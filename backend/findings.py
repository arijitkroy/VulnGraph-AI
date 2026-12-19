"""Validation of imported SARIF metadata. No repository code is executed."""

import json, re
from collections import defaultdict
from urllib.parse import unquote, urlsplit

from .inventory import safe, clean, digest
from .catalog import package_key
from .dependencies import compare

REFERENCE = re.compile(
    r"(?<![\w-])(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|CWE[-:]\d{1,6})\b",
    re.I,
)


def string(value, limit=4096):
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > limit
        or "\x00" in value
    ):
        raise ValueError("Invalid string")
    return value


def integer(value):
    if type(value) is not int or value < 0:
        raise ValueError("Invalid index")
    return value


def relative(uri):
    uri = string(uri, 1600)
    parsed = urlsplit(uri)
    if (
        parsed.scheme
        or parsed.netloc
        or parsed.query
        or parsed.fragment
        or uri != uri.strip()
        or not uri.isprintable()
    ):
        raise ValueError("Expected repository relative URI")
    return safe(unquote(uri, errors="strict"))


def location(loc, artifacts, hashes, files):
    physical = loc["physicalLocation"]
    artifact = physical["artifactLocation"]
    path = relative(artifact["uri"]) if "uri" in artifact else None
    if artifact.get("index", -1) != -1:
        indexed = artifacts[integer(artifact["index"])]
        if not indexed or (path and indexed != path):
            raise ValueError("Conflicting artifact references")
        path = indexed
    info = files[path]
    region = physical["region"]
    start = integer(region["startLine"])
    end = integer(region.get("endLine", start))
    if not 1 <= start <= end <= info["lines"]:
        raise ValueError("Invalid span")
    if "startColumn" in region and integer(region["startColumn"]) < 1:
        raise ValueError()
    if "endColumn" in region:
        col = integer(region["endColumn"])
        if col < 1 or (start == end and col < region.get("startColumn", 1)):
            raise ValueError()
    if path in hashes and hashes[path] != info["hash"]:
        raise ValueError("Hash mismatch")
    return dict(
        path=path,
        line=start,
        end_line=end,
        start_column=region.get("startColumn"),
        end_column=region.get("endColumn"),
        file_hash=info["hash"],
        hash_matched=path in hashes,
    )


def repository_slug(value):
    return (
        string(value)
        .lower()
        .rstrip("/")
        .removesuffix(".git")
        .removeprefix("https://github.com/")
        .removeprefix("git@github.com:")
    )


def provenance(run, snapshot):
    vcs = run.get("versionControlProvenance", [])
    if len(vcs) > 1:
        raise ValueError("Multiple revisions unsupported")
    origin = vcs[0] if vcs else {}
    props = run.get("properties", {})
    for source, key in ((origin, "revisionId"), (props, "revision")):
        if key in source and string(source[key]) != snapshot["revision"]:
            raise ValueError("Revision mismatch")
    if "repository" in props and string(props["repository"]) != snapshot["name"]:
        raise ValueError("Repository mismatch")
    if "repositoryUri" in origin and repository_slug(
        origin["repositoryUri"]
    ) != repository_slug(snapshot["name"]):
        raise ValueError("Repository URI mismatch")
    if (
        "archiveSha256" in props
        and string(props["archiveSha256"]).lower() != snapshot["digest"]
    ):
        raise ValueError("Archive mismatch")
    return dict(
        repository=snapshot["name"],
        revision=snapshot["revision"],
        archive_sha256=snapshot["digest"],
        repository_matched="repositoryUri" in origin or "repository" in props,
        revision_matched="revisionId" in origin or "revision" in props,
        archive_matched="archiveSha256" in props,
    )


def canonical(value):
    value = value.upper().replace(":", "-")
    if value.startswith("GHSA-"):
        return "GHSA-" + value[5:].lower()
    if value.startswith("CWE-"):
        return f"CWE-{int(value[4:])}"
    return value


def dependency_claim(claim, inventory):
    path = relative(claim["manifest"])
    eco, name = package_key(string(claim["ecosystem"], 64), string(claim["name"], 512))
    version = string(claim["version"], 256)
    if (
        "[redacted]" in name
        or "[redacted]" in version
        or path.split("/")[-1] == "go.sum"
    ):
        raise ValueError("Missing package evidence")
    locked = inventory[(path, eco, name, version)]
    return dict(manifest=path, ecosystem=eco, name=name, version=version, locked=locked)


def sarif(doc, snapshot):
    files = snapshot["inventory"]["files"]
    packages = {
        (path, *package_key(eco, name), version): locked
        for path, eco, name, version, locked in snapshot["inventory"]["packages"]
    }
    if not isinstance(doc["runs"], list) or not doc["runs"]:
        raise ValueError()
    for run in doc["runs"]:
        claims = provenance(run, snapshot)
        driver = run["tool"]["driver"]
        tool = clean(string(driver["name"], 200))
        rules = driver.get("rules", [])
        by_id = {string(rule["id"], 512): rule for rule in rules}
        if len(by_id) != len(rules):
            raise ValueError("Duplicate rule IDs")
        artifacts = []
        hashes = {}
        for entry in run.get("artifacts", []):
            uri = entry.get("location", {}).get("uri")
            path = relative(uri) if uri is not None else None
            artifacts.append(path)
            for algorithm, val in entry.get("hashes", {}).items():
                if algorithm.lower().replace("-", "") != "sha256":
                    continue
                sha = string(val).lower()
                if (
                    not path
                    or not re.fullmatch("[a-f0-9]{64}", sha)
                    or hashes.get(path, sha) != sha
                ):
                    raise ValueError()
                hashes[path] = sha
        for result in run["results"]:
            if result.get("kind", "fail") not in ("fail", "review", "open"):
                continue
            locations = result["locations"]
            if not isinstance(locations, list) or not 1 <= len(locations) <= 32:
                raise ValueError()
            spans = [location(loc, artifacts, hashes, files) for loc in locations]
            primary = spans[0]
            rule = result.get("ruleId")
            if result.get("ruleIndex", -1) != -1:
                indexed = rules[integer(result["ruleIndex"])]["id"]
                if rule is not None and rule != indexed:
                    raise ValueError("Rule mismatch")
                rule = indexed
            rule = string(rule, 512)
            meta = by_id.get(rule, {})
            level = result.get(
                "level", meta.get("defaultConfiguration", {}).get("level", "warning")
            )
            priority = {
                "error": "High",
                "warning": "Medium",
                "note": "Low",
                "none": "Informational",
            }[level]
            text = clean(string(result["message"]["text"], 100000))
            tags = meta.get("properties", {}).get("tags", [])
            if not isinstance(tags, list):
                raise ValueError()
            refs = sorted(
                {
                    canonical(m)
                    for m in REFERENCE.findall(
                        " ".join([rule, text, *[str(tag)[:256] for tag in tags[:100]]])
                    )
                }
            )
            if len(refs) > 32:
                raise ValueError()
            properties = result.get("properties", {})
            extra = {}
            if "vulngraphDependency" in properties:
                extra["dependency"] = dependency_claim(
                    properties["vulngraphDependency"], packages
                )
            yield dict(
                **extra,
                kind="finding",
                source=tool,
                version=clean(
                    driver.get("semanticVersion", driver.get("version", "unspecified"))
                ),
                title=clean(rule),
                text=text,
                path=primary["path"],
                line=primary["line"],
                end_line=primary["end_line"],
                locations=spans,
                validation=claims,
                identifiers=refs,
                level=level,
                priority=priority,
                fix=clean(
                    meta.get("help", {}).get("text")
                    or "Consult the rule documentation and review manually."
                ),
            )


def annotate(db, items):
    groups = defaultdict(list)
    refs = set()
    for f in items:
        if f["kind"] != "finding":
            continue
        f["identifiers"] = sorted(
            {canonical(code) for code in f.get("identifiers", [])}
        )
        refs.update(f["identifiers"])
        groups[(f["source"], f["title"], f["path"])].append(f)
    evidence = defaultdict(list)
    package_refs = defaultdict(list)
    keys = sorted(refs)
    for n in range(0, len(keys), 200):
        batch = keys[n : n + 200]
        marks = ",".join("?" for _ in batch)
        for row in db.execute(
            f"SELECT source,identifier,body FROM advisory WHERE identifier IN ({marks}) AND source IN ('nvd','github','kev','cwe','osv')",
            tuple(batch),
        ):
            item = json.loads(row["body"])
            if not item["withdrawn"] and row["source"] in ("github", "osv"):
                for affected in item["affected"]:
                    eco, name = package_key(affected["ecosystem"], affected["name"])
                    package_refs[(row["identifier"], eco, name)].append(
                        (row["source"], affected)
                    )
            evidence[row["identifier"]].append(
                dict(
                    source=row["source"],
                    withdrawn=item["withdrawn"],
                    modified=item["modified"],
                    cvss=item["cvss"],
                    vector=item["vector"],
                    remediation=item["remediation"],
                    reference=next(iter(item["references"]), None),
                )
            )
    for key, group in groups.items():
        end = 0
        cluster = []
        for f in sorted(group, key=lambda x: (x["line"], x["key"])):
            if f["line"] > end:
                cluster = []
            end = max(end, f.get("end_line", f["line"]))
            if cluster:
                f["overlaps"] = cluster[0]["key"]
                cluster[0].setdefault("overlaps", f["key"])
            cluster.append(f)
            f["catalog"] = {i: evidence[i] for i in f.get("identifiers", [])}
            f["patch_references"] = []
            dep = f.get("dependency")
            if dep and dep["locked"]:
                for code in f["catalog"]:
                    for source, affected in package_refs.get(
                        (code, dep["ecosystem"], dep["name"]), []
                    ):
                        status, fixes = compare(
                            dep["ecosystem"], dep["version"], True, affected
                        )
                        if status == "Locked version match" and fixes:
                            f["patch_references"].append(
                                dict(source=source, identifier=code, versions=fixes)
                            )
            f["unconfirmed"] = [
                i
                for i, rows in f["catalog"].items()
                if not any(not r["withdrawn"] for r in rows)
            ]
            f["location_checked"] = bool(f.get("locations"))
            f["fingerprint"] = digest(
                json.dumps(
                    [*key, f["line"], f.get("end_line", f["line"]), f["text"], dep],
                    sort_keys=True,
                ).encode()
            )


def compare_findings(previous, current):
    """Compare normalized report identities, never infer remediation from absence."""
    groups = defaultdict(lambda: {"before": [], "after": []})
    tools = {"before": set(), "after": set()}
    for side, items in (("before", previous), ("after", current)):
        for item in items:
            if item["kind"] != "finding":
                continue
            tools[side].add((item["source"], item["version"]))
            group = groups[item["fingerprint"]]
            group.update(
                path=item["path"],
                line=item["line"],
                rule=item["title"],
                source=item["source"],
            )
            group[side].append(
                dict(
                    key=item["key"],
                    status=item["status"],
                    version=item["version"],
                    score=item["risk"]["points"],
                )
            )
    counts = {"New report": 0, "Repeated report": 0, "No longer reported": 0}
    rows = []
    for fingerprint, group in sorted(groups.items()):
        state = (
            "New report"
            if not group["before"]
            else "Repeated report" if group["after"] else "No longer reported"
        )
        counts[state] += 1
        rows.append(dict(group, fingerprint=fingerprint, change=state))
    return dict(
        items=rows, counts=counts, scanners={k: sorted(v) for k, v in tools.items()}
    )

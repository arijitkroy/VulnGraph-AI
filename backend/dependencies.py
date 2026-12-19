"""Local review of version evidence against published package metadata."""

from collections import defaultdict
from pathlib import PurePosixPath
import json, re
from packaging.specifiers import SpecifierSet
from packaging.version import Version
from semantic_version import NpmSpec, Version as SemVer
from .catalog import package_key


def matches_range(ecosystem, version, constraint):
    if not constraint or len(constraint) > 300 or len(version) > 128:
        return None
    try:
        if ecosystem == "PyPI":
            return SpecifierSet(constraint).contains(Version(version), prereleases=True)
        if ecosystem == "npm":
            return NpmSpec(
                re.sub(r"(<=|>=|<|>|=)\s+", r"\1", constraint.replace(",", " "))
            ).match(SemVer(version))
    except (ValueError, OverflowError):
        return None
    return None


def osv_interval(version, ranges):
    """Handle simple OSV SEMVER events only, preserving unknowns."""
    if not ranges:
        return None, []
    uncertain = False
    fixes = set()
    matched = False
    try:
        point = SemVer(version.removeprefix("v"))
        for group in ranges:
            if group.get("type") != "SEMVER":
                uncertain = True
                continue
            if not group.get("events"):
                uncertain = True
                continue
            opened = None
            for event in group["events"]:
                if len(event) != 1:
                    return None, []
                kind, bound = next(iter(event.items()))
                if kind == "introduced":
                    if opened is not None:
                        return None, []
                    opened = bound == "0" or point >= SemVer(bound.removeprefix("v"))
                elif kind in ("fixed", "last_affected", "limit") and opened is not None:
                    end = SemVer(bound.removeprefix("v"))
                    if opened and (
                        point < end or kind == "last_affected" and point == end
                    ):
                        matched = True
                        if kind == "fixed":
                            fixes.add(bound)
                    opened = None
                else:
                    return None, []
            matched = matched or bool(opened)
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError):
        return None, []
    return (True if matched else None if uncertain else False), sorted(fixes)


def compare(eco, version, locked, affected):
    fixes = [affected["fixed"]] if affected.get("fixed") else []
    pinned = eco == "PyPI" and re.fullmatch(r"==[^*,; ]+", version)
    if not locked and not pinned:
        return "Unresolved declaration", fixes
    value = version[2:] if pinned else version
    exact = value in affected.get("versions", [])
    in_range, osv_fixes = osv_interval(value, affected.get("ranges", []))
    constraint = affected.get("constraint")
    result = matches_range(eco, value, constraint)
    if exact or result or in_range:
        return ("Locked version match" if locked else "Declared pin match"), sorted(
            set(fixes + osv_fixes)
        )
    if (result is False and not affected.get("ranges")) or (
        in_range is False and not constraint
    ):
        return None, []
    return "Manual version review", fixes


def review(db, inventory):
    by_package = defaultdict(set)
    roots = set()
    nested = set()
    for path, f in inventory["files"].items():
        for parent, relation, child in f.get("relationships", []):
            (roots if parent == "<root>" else nested).add((path, child.lower()))
    for path, eco, name, version, locked in inventory["packages"]:
        if PurePosixPath(path).name == "go.sum" or "[redacted]" in name:
            continue
        by_package[package_key(eco, name)].add((path, version, locked))
    catalog = {}
    byte_count = 0
    keys = sorted(by_package)
    truncated = False
    # Bound the response even for large monorepos and repeated advisories.
    for start in range(0, len(keys), 150):
        batch = keys[start : start + 150]
        values = ",".join(["(?,?)"] * len(batch))
        rows = db.execute(
            f"""WITH wanted(eco,pkg) AS (VALUES {values})
        SELECT DISTINCT a.source,a.identifier,a.body FROM wanted w JOIN advisory_package p
        ON p.ecosystem=w.eco AND p.package=w.pkg JOIN advisory a
        ON p.source=a.source AND p.identifier=a.identifier ORDER BY a.source,a.identifier LIMIT 1001""",
            tuple(v for pair in batch for v in pair),
        )
        for r in rows:
            if (r["source"], r["identifier"]) in catalog:
                continue
            byte_count += len(r["body"].encode())
            if len(catalog) >= 1000 or byte_count > 24000000:
                truncated = True
                break
            catalog[(r["source"], r["identifier"])] = json.loads(r["body"])
        if truncated:
            break
    kev = {
        row["identifier"]: json.loads(row["body"])["remediation"]
        for row in db.execute("SELECT identifier,body FROM advisory WHERE source='kev'")
    }
    results = []
    examined = 0
    for (source, identifier), doc in catalog.items():
        cves = [s for s in [identifier, *doc["aliases"]] if s.startswith("CVE-")]
        for affected in doc["affected"]:
            eco, name = key = package_key(affected["ecosystem"], affected["name"])
            entries = by_package.get(key, set())
            resolved = {
                PurePosixPath(path).parent for path, _, locked in entries if locked
            }
            for path, version, locked in sorted(entries):
                if not locked and PurePosixPath(path).parent in resolved:
                    continue
                examined += 1
                if examined > 50000 or len(results) >= 2000:
                    truncated = True
                    break
                status, fixes = compare(eco, version, locked, affected)
                if not status:
                    continue
                relationship = "Unknown"
                if eco == "npm":
                    if (path, name) in roots:
                        relationship = "Root declaration"
                    elif (path, name) in nested:
                        relationship = "Nested declaration"
                    elif PurePosixPath(path).name == "package.json":
                        relationship = "Manifest declaration"
                results.append(
                    dict(
                        package=name,
                        ecosystem=eco,
                        path=path,
                        version=version,
                        locked=locked,
                        relationship=relationship,
                        source=source,
                        identifier=identifier,
                        cves=cves,
                        modified=doc["modified"],
                        status=status,
                        constraint=affected.get("constraint"),
                        fixes=fixes,
                        cvss=doc["cvss"],
                        kev={c: kev[c] for c in cves if c in kev},
                        reference=next(iter(doc["references"]), None),
                    )
                )
            if examined > 50000 or len(results) >= 2000:
                break
        if examined > 50000 or len(results) >= 2000:
            truncated = True
            break
    results.sort(key=lambda x: (not x["locked"], x["package"], x["identifier"]))
    feeds = [
        dict(r)
        for r in db.execute(
            "SELECT source,since_date,watermark,last_success,last_error FROM feed ORDER BY source"
        )
    ]
    return dict(items=results, truncated=truncated, feeds=feeds, packages=len(keys))

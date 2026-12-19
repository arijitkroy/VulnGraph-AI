"""Shared advisory catalog. Offline uploads always have distinct provenance."""

import json, re
from datetime import datetime, timezone
from pydantic import BaseModel, Field, field_validator

ecosystems = {
    "pip": "PyPI",
    "pypi": "PyPI",
    "npm": "npm",
    "go": "Go",
    "golang": "Go",
    "rust": "Cargo",
    "crates.io": "Cargo",
    "cargo": "Cargo",
    "maven": "Maven",
    "nuget": "NuGet",
    "composer": "Packagist",
    "packagist": "Packagist",
}


def package_key(eco, name):
    eco = ecosystems.get(eco.lower(), eco)
    if eco == "PyPI":
        name = re.sub(r"[-_.]+", "-", name).lower()
    elif eco in ("NuGet", "Packagist", "npm"):
        name = name.lower()
    return eco, name


class Package(BaseModel):
    ecosystem: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=512)
    constraint: str | None = Field(None, max_length=2000)
    fixed: str | None = Field(None, max_length=256)
    versions: list[str] = Field(default_factory=list, max_length=10000)
    ranges: list[dict] = Field(default_factory=list, max_length=256)


class Advisory(BaseModel):
    identifier: str = Field(pattern=r"^[A-Za-z0-9_.:-]{2,160}$")
    aliases: list[str] = Field(default_factory=list, max_length=200)
    title: str = Field(min_length=1, max_length=2000)
    description: str = Field(default="", max_length=100000)
    published: str | None = None
    modified: str
    withdrawn: bool = False
    cwes: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    severity: str | None = None
    cvss: float | None = Field(None, ge=0, le=10)
    vector: str | None = None
    remediation: str | None = None
    affected: list[Package] = Field(default_factory=list, max_length=1000)

    @field_validator("modified", "published")
    @classmethod
    def timestamp(cls, value):
        if value is None:
            return value
        dt = datetime.fromisoformat(value)
        if not dt.tzinfo:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()


def github(d):
    score = d.get("cvss") or {}
    return Advisory(
        identifier=d["ghsa_id"],
        aliases=[d["cve_id"]] if d.get("cve_id") else [],
        title=d["summary"],
        description=d.get("description") or "",
        published=d.get("published_at"),
        modified=d["updated_at"],
        withdrawn=bool(d.get("withdrawn_at")),
        severity=d.get("severity"),
        cvss=score.get("score"),
        vector=score.get("vector_string"),
        references=[d["html_url"], *(d.get("references") or [])],
        cwes=[c["cwe_id"] for c in d.get("cwes") or [] if c.get("cwe_id")],
        affected=[
            Package(
                ecosystem=v["package"]["ecosystem"],
                name=v["package"]["name"],
                constraint=v.get("vulnerable_version_range"),
                fixed=v.get("first_patched_version"),
            )
            for v in d["vulnerabilities"]
        ],
    )


def kev(d):
    key = d["cveID"]
    return Advisory(
        identifier=key,
        title=d["vulnerabilityName"],
        description=d["shortDescription"],
        modified=d["dateAdded"],
        remediation=d["requiredAction"],
        cwes=d.get("cwes") or [],
        references=[
            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext="
            + key
        ],
    )


def nvd(d):
    c = d["cve"]
    desc = next((r["value"] for r in c["descriptions"] if r["lang"] == "en"), "")
    metrics = c.get("metrics", {})
    scores = [
        v
        for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
        for v in metrics.get(k, [])
    ]
    score = next(
        (v for v in scores if v.get("type") == "Primary"), scores[0] if scores else {}
    ).get("cvssData", {})
    return Advisory(
        identifier=c["id"],
        title=desc[:180] or c["id"],
        description=desc,
        modified=c["lastModified"],
        published=c.get("published"),
        withdrawn=c.get("vulnStatus") == "Rejected",
        cvss=score.get("baseScore"),
        vector=score.get("vectorString"),
        severity=score.get("baseSeverity"),
        references=[
            "https://nvd.nist.gov/vuln/detail/" + c["id"],
            *[r["url"] for r in c.get("references", [])],
        ],
        cwes=sorted(
            {
                w["value"]
                for weakness in c.get("weaknesses", [])
                for w in weakness["description"]
                if w["value"].startswith("CWE-")
            }
        ),
    )


def osv(d):
    severity = next(
        (v for v in d.get("severity", []) if v.get("type") in {"CVSS_V3", "CVSS_V4"}),
        {},
    )
    return Advisory(
        identifier=d["id"],
        title=d.get("summary") or d["id"],
        description=d.get("details", ""),
        modified=d["modified"],
        published=d.get("published"),
        withdrawn=bool(d.get("withdrawn")),
        vector=severity.get("score"),
        aliases=d.get("aliases", []),
        references=[r["url"] for r in d.get("references", [])],
        cwes=d.get("database_specific", {}).get("cwe_ids", []) or [],
        affected=[
            Package(
                ecosystem=a["package"]["ecosystem"],
                name=a["package"]["name"],
                versions=a.get("versions", []),
                ranges=a.get("ranges", []),
            )
            for a in d.get("affected", [])
            if a.get("package")
        ],
    )


def save(db, source, item):
    key = (source, item.identifier)
    body = item.model_dump_json()
    if len(body) > 1500000 or "\\u0000" in body:
        raise ValueError("Record size or encoding")
    text = " ".join(
        [
            item.identifier,
            *item.aliases,
            *item.cwes,
            item.title,
            item.description[:4000],
            *[a.name for a in item.affected],
        ]
    ).lower()
    updated = db.execute(
        """INSERT INTO advisory(source,identifier,modified,body,search_text) VALUES(?,?,?,?,?)
      ON CONFLICT(source,identifier) DO UPDATE SET modified=excluded.modified,body=excluded.body,search_text=excluded.search_text
      WHERE advisory.body<>excluded.body AND (excluded.modified>=advisory.modified OR excluded.source='kev')""",
        (*key, item.modified, body, text),
    ).rowcount
    if updated:
        db.execute("DELETE FROM advisory_package WHERE source=? AND identifier=?", key)
        if not item.withdrawn:
            for eco, name in {package_key(a.ecosystem, a.name) for a in item.affected}:
                db.execute(
                    "INSERT INTO advisory_package VALUES(?,?,?,?)", (eco, name, *key)
                )
    return updated


def browse(db, q, source, offset, limit):
    like = q.lower().replace("!", "!!").replace("%", "!%").replace("_", "!_")
    where = " WHERE search_text LIKE ? ESCAPE '!'"
    args = ["%" + like + "%"]
    if source:
        where += " AND source=?"
        args.append(source)
    total = db.execute(
        "SELECT COUNT(*) AS n FROM advisory" + where, tuple(args)
    ).fetchone()["n"]
    rows = db.execute(
        "SELECT source,body FROM advisory"
        + where
        + " ORDER BY modified DESC,identifier,source LIMIT ? OFFSET ?",
        (*args, limit, offset),
    )
    return dict(
        total=total,
        items=[dict(json.loads(r["body"]), source=r["source"]) for r in rows],
    )

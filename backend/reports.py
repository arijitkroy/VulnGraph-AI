from .store import database, distributed
from .scope import workspace
from .dependencies import review as package_review
import hashlib
from fastapi import HTTPException
import json, html, io, textwrap
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import quote
from fastapi import Response
from reportlab.pdfgen.canvas import Canvas


def export(row, fmt):
    findings = [i for i in row["records"] if i["kind"] == "finding"]
    findings.sort(key=lambda f: (-f["risk"]["points"], f["path"], f["line"]))
    inv = row["inventory"]
    now = datetime.now(timezone.utc).isoformat()
    counts = dict(Counter(i["priority"] for i in findings))
    limit = "Imported SARIF only. Locations checked against inventory. No independent verification or dependency exposure determination."
    levels = dict(Counter(f["level"] for f in findings))
    active = sum(bool(f["active"]) for f in findings)
    urgent = sum(
        f["active"] and f["priority"] in ("High", "Critical") for f in findings
    )
    tools = sorted({f["source"] + " " + f["version"] for f in findings})
    method = "Review of imported scanner records, indexed file ranges, reviewer context and local advisory metadata. Review decisions are attestations. No independent verification is recorded."
    summary = f"{len(findings)} imported findings in scope. {active} active, including {urgent} High or Critical by internal priority."
    headings = {}
    lines = []

    def heading(title):
        headings[len(lines)] = title
        lines.append(title)

    heading("Executive summary")
    lines.extend(
        [
            summary,
            (
                "Review active high-priority records first."
                if urgent
                else "Check coverage and outstanding decisions before drawing conclusions."
            ),
        ]
    )
    heading("Assessment scope")
    lines.extend(
        [
            row["name"] + " / " + row["revision"],
            now,
            "Archive SHA-256 " + row["digest"],
            "Selection " + json.dumps(row["selection"]),
            "Scanner versions in selection: " + (", ".join(tools) or "none"),
        ]
    )
    heading("Methodology and limitations")
    lines.extend(
        [
            method,
            limit,
            "Internal scores prioritize review. Advisory CVSS values describe published records only.",
            f"{len(inv['files'])} files | {len(inv['packages'])} package entries | {len(inv['warnings'])} warnings",
            *["Inventory warning: " + str(w) for w in inv["warnings"]],
        ]
    )
    heading("Findings by severity")
    lines.extend(
        [
            "Scanner levels " + json.dumps(levels),
            "Internal priority " + json.dumps(counts),
            "",
        ]
    )
    heading("Evidence and remediation")
    if not findings:
        lines.append("No imported results match these filters.")
    for f in findings:
        lines.extend(
            [
                f"{f['priority']} {f['risk']['points']}/100 | {f['status']} | {f['title']}",
                f"{f['source']} {f['version']} / {f['path']}:{f['line']}",
                *[
                    f"Evidence: {loc['path']} lines {loc['line']}-{loc.get('end_line',loc['line'])} | SHA-256 {inv['files'].get(loc['path'],{}).get('hash','unavailable')}"
                    for loc in f.get("locations", [f])
                ],
                "Validation: " + f["risk"]["evidence"],
                "Score components: " + json.dumps(f["risk"]["factors"]),
                "Missing context: " + (", ".join(f["risk"]["unknown"]) or "none"),
                f["text"],
                "Guidance: " + f["fix"],
                *(
                    ["Package claim: " + json.dumps(f["dependency"])]
                    if f.get("dependency")
                    else []
                ),
                *[
                    f"Published fix metadata: {r['source']} {r['identifier']} / "
                    + ", ".join(r["versions"])
                    for r in f["patch_references"]
                ],
                f["remediation"]["next_step"],
                *["Unconfirmed identifier: " + code for code in f["unconfirmed"]],
                *[
                    f"{code} / {record['source']} / {record['modified']} / CVSS {record['cvss'] if record['cvss'] is not None else 'unavailable'} / {'withdrawn' if record['withdrawn'] else 'catalog entry'}"
                    for code, entries in f["catalog"].items()
                    for record in entries
                ],
                *[
                    field
                    for guide in f["remediation"]["guides"]
                    for field in (
                        "If confirmed: "
                        + guide["classification"]
                        + " / "
                        + guide["topic"],
                        guide["cause"],
                        guide["impact"],
                        guide["change"],
                        guide["compatibility"],
                        guide["verify"],
                        guide["reference"],
                    )
                ],
                *[
                    r["created"]
                    + " "
                    + r["actor"]
                    + " "
                    + r["status"]
                    + " "
                    + r["note"]
                    for r in f["reviews"]
                ],
                "",
            ]
        )
    if "dependency_review" in row:
        review = row["dependency_review"]
        heading("Dependency advisory review")
        lines.extend(
            [
                "Published metadata only. Verify applicability and compatibility before upgrading.",
                "Absence of matches does not establish safety.",
            ]
        )
        for source in review["feeds"]:
            lines.append(
                f"{source['source']} through {source['watermark'] or 'no successful sync'} | {source['last_error'] or 'no recorded error'}"
            )
        if review["truncated"]:
            lines.append("Review limit reached. Results are incomplete.")
        for entry in review["items"]:
            lines.extend(
                [
                    f"{entry['status']} | {entry['package']} {entry['version']} | {entry['path']}",
                    f"{entry['source']} / {entry['identifier']} | {entry['modified']}",
                    "Published fix metadata: "
                    + (", ".join(entry["fixes"]) or "unavailable"),
                    entry["reference"] or "",
                ]
            )
    heading("Dependency inventory")
    lines.extend(
        f"{eco} / {pkg} {version} ({'checksum' if path.split('/')[-1]=='go.sum' else 'locked' if locked else 'declared'}) {path}"
        for path, eco, pkg, version, locked in inv["packages"]
    )
    if fmt == "preview":
        return dict(
            generated=now, lines=lines[:400], total=len(lines), headings=list(headings)
        )
    if fmt == "cdx":
        data = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                dict(
                    type="library",
                    name=p,
                    version=v,
                    properties=[dict(name="ecosystem", value=e)],
                )
                for e, p, v in sorted(
                    {(e, p, v) for _, e, p, v, locked in inv["packages"] if locked}
                )
            ],
        }
    elif fmt == "sarif":
        data = dict(
            version="2.1.0",
            runs=[
                dict(
                    tool=dict(driver=dict(name=f["source"], version=f["version"])),
                    properties=dict(
                        generated=now,
                        methodology=method,
                        selection=row["selection"],
                        reviewSnapshot=dict(
                            repository=row["name"],
                            revision=row["revision"],
                            archiveSha256=row["digest"],
                        ),
                        scannerClaims=f.get("validation", {}),
                    ),
                    results=[
                        dict(
                            ruleId=f["title"],
                            level=f["level"],
                            message=dict(text=f["text"]),
                            locations=[
                                dict(
                                    physicalLocation=dict(
                                        artifactLocation=dict(uri=quote(loc["path"])),
                                        region=dict(
                                            startLine=loc["line"],
                                            endLine=loc.get("end_line", loc["line"]),
                                        ),
                                    )
                                )
                                for loc in f.get("locations", [f])
                            ],
                            properties=dict(
                                review=f["status"],
                                internalPriority=f["risk"],
                                fingerprint=f["fingerprint"],
                                identifiers=f.get("identifiers", []),
                                remediation=f["remediation"],
                            ),
                        )
                    ],
                )
                for f in findings
            ],
        )
    elif fmt == "pdf":
        buf = io.BytesIO()
        pdf = Canvas(buf, pagesize=(595, 842))
        y = 0
        pdf.setTitle("VulnGraph AI | Assessment")
        for idx, line in enumerate(lines):
            for part in textwrap.wrap(line, 84) or [""]:
                if y < (90 if idx in headings else 55):
                    if y:
                        pdf.showPage()
                    pdf.setFillColorRGB(0.06, 0.22, 0.29)
                    pdf.rect(0, 795, 595, 47, fill=1, stroke=0)
                    pdf.setFillColorRGB(1, 1, 1)
                    pdf.drawString(
                        36,
                        813,
                        "VULNGRAPH AI    /    REVIEW RECORD                                   "
                        + str(pdf.getPageNumber()),
                    )
                    pdf.setFillColorRGB(0.1, 0.15, 0.22)
                    pdf.setFont("Courier", 10)
                    y = 770
                if idx in headings:
                    pdf.setFont("Helvetica-Bold", 14)
                    pdf.setFillColorRGB(0.02, 0.37, 0.38)
                pdf.drawString(36, y, part)
                pdf.setFont("Courier", 10)
                pdf.setFillColorRGB(0.1, 0.15, 0.22)
                y -= 23 if idx in headings else 14
        pdf.save()
        data = buf.getvalue()
    elif fmt == "html":
        data = (
            '<!doctype html><meta charset="utf-8"><title>VulnGraph AI assessment</title><style>body{max-width:85ch;margin:3em auto;padding:1em;color:#162f42;font:16px/1.5 system-ui;overflow-wrap:anywhere}h2{border-top:2px solid #08746b;color:#08746b;padding-top:1em;break-after:avoid}p{white-space:pre-wrap;margin:.4em 0}</style><h1>VulnGraph AI / Assessment</h1>'
            + "".join(
                (
                    f"<h2>{html.escape(line)}</h2>"
                    if i in headings
                    else f"<p>{html.escape(line)}</p>"
                )
                for i, line in enumerate(lines)
            )
        )
    elif fmt == "md":
        data = "\n".join(
            (
                "\n## " + line + "\n"
                if i in headings
                else "\n".join("    " + s for s in (line.splitlines() or [""]))
            )
            for i, line in enumerate(lines)
        )
    else:
        data = dict(
            row,
            generated=now,
            summary=counts,
            limitations=limit,
            methodology=method,
            executive_summary=summary,
            scanner_levels=levels,
            scanner_versions=tools,
        )
    return Response(
        json.dumps(data) if isinstance(data, dict) else data,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="assessment.{fmt}"'},
    )


def render(row, fmt, scope, priority, progress=None):
    row["selection"] = {"scope": scope, "priority": priority}
    row["records"] = [
        item
        for item in row["records"]
        if item["kind"] != "finding"
        or (priority == "all" or item["priority"] == priority)
        and (
            scope == "all"
            or scope == "active"
            and item["active"]
            or scope == "supported"
            and item["status"] == "Evidence-supported"
        )
    ]
    if fmt not in ("cdx", "sarif"):
        if progress:
            progress("DEPENDENCIES")
        with database() as db:
            row["dependency_review"] = package_review(db, row["inventory"])
    if progress:
        progress("RENDERING")
    return export(row, fmt)


def archive(db, sid, row, actor, result, fmt, scope, priority):
    payload = result.body
    if len(payload) > 16 * 1024 * 1024:
        raise HTTPException(
            413,
            "Report exceeds 16 MiB archive limit. Download directly or narrow filters.",
        )
    current = db.execute(
        "SELECT digest,state FROM snapshots WHERE id=? AND owner=?"
        + (" FOR UPDATE" if distributed else ""),
        (sid, workspace.get()),
    ).fetchone()
    if (
        not current
        or current["state"] != "COMPLETED"
        or current["digest"] != row["digest"]
    ):
        raise HTTPException(409, "Snapshot changed")
    rid = db.execute(
        "INSERT INTO report_archive(snapshot,created,actor,format,scope,priority,size,digest,payload) VALUES(?,?,?,?,?,?,?,?,?) RETURNING id",
        (
            sid,
            datetime.now(timezone.utc).isoformat(),
            actor,
            fmt,
            scope,
            priority,
            len(payload),
            hashlib.sha256(payload).hexdigest(),
            payload,
        ),
    ).fetchone()["id"]
    db.execute(
        "DELETE FROM report_archive WHERE snapshot=? AND id NOT IN (SELECT id FROM report_archive WHERE snapshot=? ORDER BY id DESC LIMIT 10)",
        (sid, sid),
    )
    return rid

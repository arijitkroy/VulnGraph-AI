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
    lines = [
        "VulnGraph AI | Assessment",
        row["name"] + " / " + row["revision"],
        now,
        "Archive SHA-256 " + row["digest"],
        limit,
        "Selection " + json.dumps(row["selection"]),
        "Internal scores prioritize review. Advisory CVSS values describe published records only.",
        f"{len(inv['files'])} files | {len(inv['packages'])} package entries | {len(inv['warnings'])} warnings",
        f"{len(findings)} findings | Internal priority {counts}",
        "",
    ]
    for f in findings:
        lines.extend(
            [
                f"{f['priority']} {f['risk']['points']}/100 | {f['status']} | {f['title']}",
                f"{f['source']} {f['version']} / {f['path']}:{f['line']}",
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
        lines.extend(
            [
                "Dependency advisory review",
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
    lines.append("Dependency inventory")
    lines.extend(
        f"{eco} / {pkg} {version} ({'checksum' if path.split('/')[-1]=='go.sum' else 'locked' if locked else 'declared'}) {path}"
        for path, eco, pkg, version, locked in inv["packages"]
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
        for line in lines:
            for part in textwrap.wrap(line, 84) or [""]:
                if y < 55:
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
                pdf.drawString(36, y, part)
                y -= 14
        pdf.save()
        data = buf.getvalue()
    elif fmt == "html":
        data = (
            '<meta charset="utf-8"><title>Assessment</title><pre style="white-space:pre-wrap;max-width:90ch;margin:4em auto;font:16px/1.6 monospace">'
            + html.escape("\n".join(lines))
            + "</pre>"
        )
    elif fmt == "md":
        data = "\n".join(
            "    " + s for line in lines for s in (line.splitlines() or [""])
        )
    else:
        data = dict(row, generated=now, summary=counts, limitations=limit)
    return Response(
        json.dumps(data) if isinstance(data, dict) else data,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="assessment.{fmt}"'},
    )

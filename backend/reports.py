import json, html, io, textwrap
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import quote
from fastapi import Response
from reportlab.pdfgen.canvas import Canvas


def export(row, fmt):
    findings = [i for i in row["records"] if i["kind"] == "finding"]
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
        f"{len(inv['files'])} files | {len(inv['packages'])} package entries | {len(inv['warnings'])} warnings",
        f"{len(findings)} findings | Internal priority {counts}",
        "",
    ]
    for f in findings:
        lines.extend(
            [
                f"{f['priority']} | {f['status']} | {f['title']}",
                f"{f['source']} {f['version']} / {f['path']}:{f['line']}",
                f["text"],
                "Guidance: " + f["fix"],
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
                    tool=dict(driver=dict(name=f["source"])),
                    results=[
                        dict(
                            ruleId=f["title"],
                            level=f["level"],
                            message=dict(text=f["text"]),
                            locations=[
                                dict(
                                    physicalLocation=dict(
                                        artifactLocation=dict(uri=quote(f["path"])),
                                        region=dict(startLine=f["line"]),
                                    )
                                )
                            ],
                            properties=dict(review=f["status"]),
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

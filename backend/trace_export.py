"""Allowlisted research metadata for one actor and snapshot."""

import csv
import io
import json

from fastapi import Response

FIELDS = """id experiment_id case_id schema_version snapshot_digest profile mode strategy disabled kind
model model_revision embedding index generation reranker rerank_weight
history_enabled history_characters corpus_sha256 corpus_size graph_limit min_cosine
expanded graph_seeds related_keys corrections budget characters retrieval_ms
rerank_ms inference_ms ms token_usage container_working_set_ratio""".split()
HIT_FIELDS = """key record_kind rank score rrf rerank status priority line
excerpt_sha256 characters""".split()
COLUMNS = [
    "snapshot",
    "created",
    *FIELDS,
    "abstained",
    "citations",
    "hits",
    "candidates",
    "signals",
]


def project(row, sid):
    trace = json.loads(row["body"])
    result = {key: trace.get(key) for key in FIELDS}
    claims = trace.get("claims") or ([trace["answer"]] if trace.get("answer") else [])
    result.update(
        snapshot=sid,
        created=row["created"],
        abstained=bool(trace.get("inconclusive")) if "inconclusive" in trace else None,
        citations=[claim.get("citations", []) for claim in claims],
        hits=[
            {**{k: hit.get(k) for k in HIT_FIELDS}, "rank": rank}
            for rank, hit in enumerate(trace["hits"], 1)
        ],
        candidates=trace.get("candidates"),
        signals=trace.get("signals"),
    )
    return result


def cell(value):
    if isinstance(value, (list, dict)):
        return json.dumps(value, allow_nan=False, separators=(",", ":"))
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def page(db, sid, actor, before, limit, fmt):
    rows = db.execute(
        """SELECT rowid AS cursor_id,created,body FROM traces
           WHERE snapshot=? AND actor=? AND rowid<? ORDER BY rowid DESC LIMIT ?""",
        (sid, actor, before, limit + 1),
    ).fetchall()
    records = [project(row, sid) for row in rows[:limit]]
    cursor = str(rows[limit - 1]["cursor_id"]) if len(rows) > limit else None
    headers = {
        "Content-Disposition": f'attachment; filename="retrieval-{sid}.{fmt}"',
        "Cache-Control": "private, no-store",
        "X-Trace-Count": str(len(records)),
    }
    if cursor:
        headers["X-Next-Before"] = cursor
    if fmt == "json":
        body = json.dumps(
            dict(export_version=1, next_before=cursor, traces=records), allow_nan=False
        )
        return Response(body, media_type="application/json", headers=headers)
    stream = io.StringIO(newline="")
    writer = csv.writer(stream)
    writer.writerow(COLUMNS)
    writer.writerows([cell(record[key]) for key in COLUMNS] for record in records)
    return Response(stream.getvalue(), media_type="text/csv", headers=headers)

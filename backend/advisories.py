import time, uuid
from typing import Literal
from fastapi import APIRouter, HTTPException, Request, BackgroundTasks, Query
from .store import database, distributed
from . import catalog, feeds

router = APIRouter(prefix="/api/v1/advisories", tags=["Advisories"])
Source = Literal["kev", "github", "nvd", "osv", "cwe", "asvs"]


def admin(request):
    from .access import operator

    operator()
    if request.state.actor != "admin":
        raise HTTPException(403, "Administrator required")


@router.get("")
def browse(
    q: str = Query("", max_length=180),
    source: str = Query("", max_length=48),
    offset: int = Query(0, ge=0),
    limit: int = Query(25, ge=1, le=100),
):
    with database() as db:
        return catalog.browse(db, q, source, offset, limit)


@router.get("/status")
def status():
    with database() as db:
        return dict(
            scheduling=distributed,
            watch_count=len(feeds.WATCH),
            interval=feeds.INTERVAL,
            sources=[
                dict(r)
                for r in db.execute(
                    "SELECT source,enabled,watermark,since_date,next_run,lease,last_success,last_error FROM feed ORDER BY source"
                )
            ],
            counts={
                r["source"]: r["n"]
                for r in db.execute(
                    "SELECT source,count(*) AS n FROM advisory GROUP BY source"
                )
            },
            history=[
                dict(r)
                for r in db.execute(
                    "SELECT * FROM feed_run ORDER BY started DESC LIMIT 30"
                )
            ],
        )


@router.post("/{source}/schedule")
def schedule(source: Source, enabled: bool, request: Request):
    admin(request)
    if enabled and source == "osv" and not feeds.WATCH:
        raise HTTPException(409, "Configure OSV_WATCH_IDS first")
    if not distributed:
        raise HTTPException(409, "Scheduling requires Celery and PostgreSQL")
    with database() as db:
        db.execute("UPDATE feed SET enabled=? WHERE source=?", (int(enabled), source))
    return {"enabled": enabled}


@router.post("/{source}/sync", status_code=202)
def synchronize(source: Source, request: Request, background: BackgroundTasks):
    admin(request)
    if source == "osv" and not feeds.WATCH:
        raise HTTPException(409, "Configure OSV_WATCH_IDS first")
    with database() as db:
        entry = db.execute("SELECT * FROM feed WHERE source=?", (source,)).fetchone()
        now = int(time.time())
        if (
            entry["lease"] > now
            or (entry["last_error"] and entry["next_run"] > now)
            or (entry["last_success"] or 0) > now - 120
        ):
            raise HTTPException(409, "Refresh already running or cooling down")
    if distributed:
        from .jobs import refresh_advisory

        refresh_advisory.delay(source, True)
    else:
        background.add_task(feeds.sync, source, True)
    return {"state": "QUEUED"}


@router.post("/import")
def upload(doc: dict, request: Request):
    admin(request)
    started = int(time.time())
    try:
        if "vulnerabilities" in doc:
            source, parser, rows = "offline-nvd", catalog.nvd, doc["vulnerabilities"]
        elif "documents" in doc:
            source, parser, rows = (
                "offline-reference",
                catalog.Advisory.model_validate,
                doc["documents"],
            )
        else:
            source, parser, rows = (
                "offline-osv",
                catalog.osv,
                doc.get("advisories", [doc]),
            )
        if not isinstance(rows, list) or not 1 <= len(rows) <= 1000:
            raise ValueError()
        with database() as db:
            count = sum(catalog.save(db, source, parser(row)) for row in rows)
            db.execute(
                "INSERT INTO feed_run(id,source,started,finished,state,changed) VALUES(?,?,?,?,'COMPLETED',?)",
                (uuid.uuid4().hex, source, started, int(time.time()), count),
            )
        return {"changed": count}
    except (TypeError, KeyError, ValueError, AttributeError, OverflowError):
        raise HTTPException(422, "Invalid advisory document or batch size") from None

"""Durable assessment queue. Keep the archive and job completion in one transaction."""

import json, time
from fastapi import HTTPException
from .store import database
from .scope import workspace
from .evidence import records
from .reports import render, archive
from .resources import dispatch_limit, job_limit


def submit(sid, actor, fmt, scope, priority):
    with database() as db:
        if not db.execute(
            "SELECT id FROM snapshots WHERE id=? AND state='COMPLETED' FOR UPDATE",
            (sid,),
        ).fetchone():
            raise HTTPException(409, "Snapshot unavailable")
        params = (sid, actor, fmt, scope, priority)
        existing = db.execute(
            "SELECT id FROM report_jobs WHERE snapshot=? AND actor=? AND format=? AND scope=? AND priority=? AND state IN ('QUEUED','SENT','RUNNING')",
            params,
        ).fetchone()
        if existing:
            return existing["id"]
        if (
            db.execute(
                "SELECT count(*) AS n FROM report_jobs WHERE snapshot=? AND state IN ('QUEUED','SENT','RUNNING')",
                (sid,),
            ).fetchone()["n"]
            >= 8
        ):
            raise HTTPException(429, "Report queue full for this snapshot")
        return db.execute(
            "INSERT INTO report_jobs(snapshot,actor,format,scope,priority) VALUES(?,?,?,?,?) RETURNING id",
            params,
        ).fetchone()["id"]


def ready():
    with database() as db:
        return db.execute(
            """UPDATE report_jobs SET state='SENT',updated=now()
          WHERE id IN (SELECT id FROM report_jobs WHERE (state='QUEUED' AND available<=now())
          OR (state='SENT' AND updated<now()-interval '2 minutes')
          OR (state='RUNNING' AND updated<now()-make_interval(secs=>?))
          ORDER BY updated LIMIT ? FOR UPDATE SKIP LOCKED) RETURNING id""",
            (job_limit + 60, dispatch_limit),
        ).fetchall()


def process(jid):
    started = time.monotonic()
    with database() as db:
        job = db.execute(
            """UPDATE report_jobs SET state='RUNNING',stage='VALIDATING',
          attempts=attempts+1,updated=now(),error=NULL,duration_ms=NULL
          WHERE id=? AND state='SENT' RETURNING *""",
            (jid,),
        ).fetchone()
        if not job:
            return
    sid = job["snapshot"]
    attempt = job["attempts"]

    def checkpoint(stage):
        with database() as db:
            if not db.execute(
                "UPDATE report_jobs SET stage=?,updated=now() WHERE id=? AND state='RUNNING' AND attempts=?",
                (stage, jid, attempt),
            ).rowcount:
                raise InterruptedError()

    try:
        if attempt > 3:
            raise TimeoutError()
        with database() as db:
            row = db.execute(
                "SELECT * FROM snapshots WHERE id=? AND owner=? AND state='COMPLETED'",
                (sid, workspace.get()),
            ).fetchone()
            if not row:
                raise InterruptedError()
            data = dict(
                row, inventory=json.loads(row["inventory"]), records=records(db, sid)
            )
        args = (job["format"], job["scope"], job["priority"])
        result = render(data, *args, progress=checkpoint)
        with database() as db:
            # Lock the parent before the child, matching snapshot deletion order.
            db.execute("SELECT id FROM snapshots WHERE id=? FOR UPDATE", (sid,))
            if not db.execute(
                "SELECT id FROM report_jobs WHERE id=? AND state='RUNNING' AND attempts=? FOR UPDATE",
                (jid, attempt),
            ).fetchone():
                return
            rid = archive(db, sid, data, job["actor"], result, *args)
            db.execute(
                "UPDATE report_jobs SET state='COMPLETED',stage='ARCHIVED',updated=now(),duration_ms=?,report_id=? WHERE id=?",
                (round((time.monotonic() - started) * 1000), rid, jid),
            )
    except InterruptedError:
        return
    except Exception as exc:
        permanent = isinstance(exc, HTTPException) or attempt >= 3
        with database() as db:
            db.execute(
                """UPDATE report_jobs SET state=?,updated=now(),duration_ms=?,error=?,available=now()+make_interval(secs=>?)
                WHERE id=? AND attempts=? AND state='RUNNING'""",
                (
                    "FAILED" if permanent else "QUEUED",
                    round((time.monotonic() - started) * 1000),
                    (
                        "Archive limit"
                        if isinstance(exc, HTTPException) and exc.status_code == 413
                        else type(exc).__name__
                    ),
                    5 * attempt,
                    jid,
                    attempt,
                ),
            )

"""Postgres outbox. Only job identifiers and workspace slugs cross Redis."""

import os, time
from celery import Celery
from .store import database
from .scope import workspace
from .inventory import ingest
from .evidence import records
from . import indexes, navigation, exports
from .telemetry import attempt
from .resources import dispatch_limit, job_limit, concurrency, memory_pressure
import json

app = Celery("vulngraph", broker=os.environ["BROKER_URL"])
app.conf.update(
    task_ignore_result=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    worker_concurrency=concurrency,
    accept_content=["json"],
    task_time_limit=job_limit,
    task_soft_time_limit=job_limit - 15,
    beat_schedule={
        "dispatch": {"task": "backend.jobs.dispatch", "schedule": 5.0},
        "advisories": {"task": "backend.jobs.due_advisories", "schedule": 60.0},
    },
)


@app.task
def due_advisories():
    now = int(time.time())
    with database() as db:
        rows = db.execute(
            "SELECT source FROM feed WHERE enabled=1 AND next_run<=? AND lease<=?",
            (now, now),
        ).fetchall()
    for row in rows:
        refresh_advisory.delay(row["source"], False)


@app.task
def refresh_advisory(source, manual=False):
    from .feeds import sync

    sync(source, manual)


def enqueue(db, sid, action, payload=None):
    db.execute(
        """INSERT INTO jobs(snapshot,action,payload,workspace) VALUES(?,?,?,?)
 ON CONFLICT(snapshot) DO UPDATE SET generation=jobs.generation+1,action=excluded.action,
 payload=excluded.payload,state='QUEUED',stage='QUEUED',units=0,total=0,available=now(),updated=now(),attempts=0,error=NULL,duration_ms=NULL""",
        (sid, action, payload, workspace.get()),
    )


@app.task
def dispatch():
    pressure = memory_pressure()
    if pressure is not None and pressure >= 0.90:
        print(
            json.dumps(
                {"event": "dispatch_deferred", "memory_ratio": round(pressure, 3)}
            ),
            flush=True,
        )
        return
    budget = 1 if pressure is not None and pressure >= 0.75 else dispatch_limit
    with database() as db:
        owners = db.execute("SELECT slug FROM workspaces ORDER BY slug").fetchall()
    for row in owners:
        owner = row["slug"]
        token = workspace.set(owner)
        try:
            dispatch_workspace(owner, budget)
        finally:
            workspace.reset(token)


def dispatch_workspace(owner, budget):
    with database() as db:
        rows = db.execute(
            """UPDATE jobs SET state='SENT',updated=now() WHERE snapshot IN
  (SELECT snapshot FROM jobs WHERE (state='QUEUED' AND available<=now()) OR (state='SENT' AND updated<now()-interval '2 minutes')
   OR (state='RUNNING' AND updated<now()-make_interval(secs=>?))
   ORDER BY updated LIMIT ? FOR UPDATE SKIP LOCKED) RETURNING snapshot,generation""",
            (job_limit + 60, budget),
        ).fetchall()
    for row in rows:
        process.delay(row["snapshot"], row["generation"], owner)
    for row in exports.ready(budget):
        report_task.delay(row["id"], owner)


@app.task
def report_task(jid, owner):
    token = workspace.set(owner)
    try:
        with attempt("report"):
            exports.process(jid)
    finally:
        workspace.reset(token)


@app.task
def process(sid, gen, owner=None):
    # Older deliveries are reclaimed by dispatch after the sent lease expires.
    if not owner:
        return
    token = workspace.set(owner)
    try:
        claim(sid, gen)
    finally:
        workspace.reset(token)


def claim(sid, gen):
    # The separate transaction serializes index writes and deletion across generations.
    with database() as lock:
        lock.execute("SELECT pg_advisory_xact_lock(?)", (sid,))
        with database() as db:
            job = db.execute(
                """UPDATE jobs SET state='RUNNING',stage=CASE action WHEN 'parse' THEN 'PARSING' WHEN 'index' THEN 'INDEXING' ELSE 'PURGING' END,units=0,total=0,duration_ms=NULL,error=NULL,updated=now(),attempts=attempts+1
    WHERE snapshot=? AND generation=? AND state='SENT' RETURNING action,payload,attempts,workspace""",
                (sid, gen),
            ).fetchone()
            if not job:
                return
            if job["attempts"] > 3:
                db.execute(
                    "UPDATE jobs SET state='FAILED',error='Retry budget exhausted',payload=NULL WHERE snapshot=?",
                    (sid,),
                )
                db.execute(
                    "UPDATE snapshots SET state='FAILED' WHERE id=? AND state IN ('QUEUED','PARSING')",
                    (sid,),
                )
                return
            if job["action"] == "parse":
                db.execute(
                    "UPDATE snapshots SET state='QUEUED' WHERE id=? AND state='PARSING'",
                    (sid,),
                )
        if job["workspace"] != workspace.get():
            raise ValueError("Delivery workspace mismatch")
        with attempt(job["action"]):
            execute_job(sid, gen, job)


def execute_job(sid, gen, job):
    started = time.monotonic()
    error = None
    state = "COMPLETED"
    published = 0.0

    def progress(stage, units=0, total=0):
        nonlocal published
        if 0 < units < total and time.monotonic() - published < 1:
            return
        published = time.monotonic()
        with database() as db:
            if not db.execute(
                "UPDATE jobs SET stage=?,units=?,total=?,updated=now() WHERE snapshot=? AND generation=? AND state='RUNNING'",
                (stage, units, total, sid, gen),
            ).rowcount:
                raise InterruptedError("Job superseded")

    try:
        if job["action"] != "purge":
            with database() as db:
                if not db.execute(
                    "SELECT 1 FROM snapshots WHERE id=? AND owner=?",
                    (sid, workspace.get()),
                ).fetchone():
                    raise ValueError("Job owner mismatch")
        if job["action"] == "parse":
            ingest(sid, job["payload"])
            with database() as db:
                row = db.execute(
                    "SELECT state FROM snapshots WHERE id=?", (sid,)
                ).fetchone()
                if not row or row["state"] != "COMPLETED":
                    state = "FAILED"
                    error = "Inventory unavailable"
        elif job["action"] == "index":
            progress("VALIDATING")
            with database() as db:
                items = records(db, sid)
                inventory = db.execute(
                    "SELECT inventory FROM snapshots WHERE id=?", (sid,)
                ).fetchone()
            if inventory:
                navigation.sync(sid, json.loads(inventory["inventory"]), progress)
            if items:
                indexes.sync(sid, items, progress)
        else:
            indexes.purge(sid)
    except Exception as exc:
        error = type(exc).__name__
        state = "FAILED" if job["attempts"] >= 3 else "QUEUED"
    with database() as db:
        updated = db.execute(
            """UPDATE jobs SET state=?,updated=now(),error=?,duration_ms=?,available=now()+make_interval(secs=>?),
   payload=CASE WHEN ?='QUEUED' THEN payload ELSE NULL END
   WHERE snapshot=? AND generation=? AND state='RUNNING'""",
            (
                state,
                error,
                int(1000 * (time.monotonic() - started)),
                5 * 2 ** (job["attempts"] - 1) if state == "QUEUED" else 0,
                state,
                sid,
                gen,
            ),
        ).rowcount
        if not updated:
            return
        if state == "COMPLETED" and job["action"] == "parse":
            enqueue(db, sid, "index")
        if state == "COMPLETED" and job["action"] == "index":
            db.execute(
                """INSERT INTO indexed(snapshot,collection,config,navigation) VALUES(?,?,?,?) ON CONFLICT(snapshot) DO UPDATE SET
    collection=excluded.collection,config=excluded.config,navigation=excluded.navigation""",
                (sid, indexes.collection, indexes.config, navigation.collection),
            )
        if state == "COMPLETED" and job["action"] == "purge":
            db.execute("DELETE FROM indexed WHERE snapshot=?", (sid,))
            db.execute("DELETE FROM jobs WHERE snapshot=?", (sid,))
        if state == "FAILED" and job["action"] == "parse":
            db.execute(
                "UPDATE snapshots SET state='FAILED' WHERE id=? AND state IN ('QUEUED','PARSING')",
                (sid,),
            )

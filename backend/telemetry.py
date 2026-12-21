"""Bounded operational counters. Only fixed names and numeric values leave the process."""

from collections import Counter
from contextlib import contextmanager
import csv, io, json, threading, time
from fastapi import Response
from .resources import memory_pressure
from .store import database, distributed

lock = threading.Lock()
counters = Counter()
started = time.monotonic()


def count(name, value=1):
    with lock:
        counters[name] += value


def duration(name, seconds):
    with lock:
        counters[name + "_seconds_count"] += 1
        counters[name + "_seconds_sum"] += seconds


@contextmanager
def timing(name):
    begin = time.monotonic()
    try:
        yield
    except Exception:
        count(name + "_failures_total")
        raise
    finally:
        duration(name, time.monotonic() - begin)


def tokens(result):
    usage = {}
    for field, kind in (("prompt_eval_count", "input"), ("eval_count", "output")):
        n = result.get(field)
        if type(n) is int and n >= 0:
            count("llm_" + kind + "_tokens_total", n)
            usage[kind] = n
    return usage


def observe(trace):
    for key in ("retrieval", "rerank", "inference"):
        ms = trace.get(key + "_ms")
        if ms is not None:
            duration(key, ms / 1000)


def sample():
    from .cache import vectors, queries

    with lock:
        values = dict(counters)
    values["process_uptime_seconds"] = int(time.monotonic() - started)
    pressure = memory_pressure()
    if pressure is not None:
        values["container_working_set_ratio"] = round(pressure, 5)
    for name, cache in (("embedding", vectors), ("query", queries)):
        for key, value in cache.stats().items():
            values[name + "_cache_" + key] = value
    with database() as db:
        values["database_up"] = db.execute("SELECT 1 AS n").fetchone()["n"]
        for queue, table in (
            [("analysis", "jobs"), ("report", "report_jobs")]
            if distributed
            else [("analysis", "snapshots")]
        ):
            groups = {
                r["state"]: r["n"]
                for r in db.execute(
                    f"SELECT state,count(*) AS n FROM {table} GROUP BY state"
                )
            }
            values[queue + "_queue_depth"] = groups.get("QUEUED", 0) + groups.get(
                "SENT", 0
            )
            values[queue + "_running"] = groups.get("RUNNING", 0) + groups.get(
                "PARSING", 0
            )
            values[queue + "_failed"] = sum(
                n for k, n in groups.items() if k.startswith("FAILED")
            )
        if distributed:
            for name, table in (("analysis", "job_events"), ("report", "report_jobs")):
                row = db.execute(
                    f"""SELECT count(*) AS n,coalesce(sum(duration_ms),0) AS total,
                    count(*) FILTER (WHERE state='FAILED') AS failures FROM {table}
                    WHERE state IN ('COMPLETED','FAILED')"""
                ).fetchone()
                values[name + "_terminal_jobs"] = row["n"]
                values[name + "_terminal_duration_seconds"] = int(row["total"]) / 1000
                values[name + "_terminal_failures"] = row["failures"]
        values["feed_errors"] = db.execute(
            "SELECT count(*) AS n FROM feed WHERE last_error IS NOT NULL AND last_error<>''"
        ).fetchone()["n"]
    return values


def download(fmt):
    values = sample()
    if fmt == "json":
        return {"as_of": int(time.time()), "measurements": values}
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["metric", "value"])
    writer.writerows(sorted(values.items()))
    return Response(
        buffer.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="operations.csv"'},
    )


def worker_summary(action, begin, previous):
    with lock:
        delta = counters - previous
    print(
        json.dumps(
            dict(
                event="worker_attempt",
                action=action,
                elapsed_ms=round((time.monotonic() - begin) * 1000),
                measurements=delta,
            )
        ),
        flush=True,
    )


@contextmanager
def attempt(action):
    with lock:
        previous = counters.copy()
    begin = time.monotonic()
    try:
        yield
    finally:
        worker_summary(action, begin, previous)

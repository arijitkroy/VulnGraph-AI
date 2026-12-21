import json, os, secrets, time, sqlite3, threading
from concurrent.futures import ThreadPoolExecutor
from typing import Literal
from fastapi import Query as QueryParam
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.staticfiles import StaticFiles
from fastapi.exceptions import RequestValidationError
from starlette.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field
from .store import database, initialize, distributed
from pathlib import Path
import hashlib, base64, re
import asyncio
from fastapi.responses import StreamingResponse
from fastapi.encoders import jsonable_encoder

if distributed:
    from .jobs import enqueue
    from . import retrieval, indexes, navigation
    from psycopg.errors import UniqueViolation
else:
    UniqueViolation = sqlite3.IntegrityError

webroot = Path("web/out") if Path("web/out/index.html").exists() else Path("frontend")
scripts = re.findall(
    rb"<script[^>]*>(.*?)</script>", (webroot / "index.html").read_bytes(), re.S
)
hashes = " ".join(
    "'sha256-" + base64.b64encode(hashlib.sha256(s).digest()).decode() + "'"
    for s in scripts
    if s
)
from .inventory import ingest, digest, clean
from .evidence import records, save, search, embed
from .reports import render, archive
from .sources import GitSource, acquire
from .advisories import router as advisory_routes
from .dependencies import review as package_review
from .risk import Context, score, CUTS
from .findings import annotate, compare_findings
from . import preferences, conversations, access, mfa
from . import research, telemetry, trace_export
from dataclasses import replace
from .scope import workspace, principal, Principal

roles = {k: os.getenv(k.upper() + "_HASH") for k in ("admin", "reviewer", "viewer")}
if not roles["admin"]:
    raise RuntimeError("Configure ADMIN_HASH")
initialize()
policy, policy_version = preferences.load()
app = FastAPI(
    dependencies=[Depends(access.authorize)],
    title="VulnGraph AI",
    openapi_url="/api/v1/openapi.json",
    docs_url=None,
    redoc_url=None,
)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])
app.include_router(advisory_routes)
base = "/api/v1"
sessions = {}
pool = ThreadPoolExecutor(1)
slots = threading.BoundedSemaphore(3)
inference = threading.Lock()
auth_lock = threading.Lock()
app.include_router(access.router(sessions, auth_lock))
app.include_router(mfa.router(sessions, auth_lock, roles, lambda: policy))


@app.middleware("http")
async def guard(request: Request, call_next):
    path = request.url.path
    if request.method not in ("GET", "HEAD"):
        origin = request.headers.get("origin")
        if origin and origin != str(request.base_url).rstrip("/"):
            return Response(status_code=403)
        if request.headers.get("x-console") != "1":
            return Response(status_code=403)
        length = request.headers.get("content-length", "")
        if (
            not length.isdigit()
            or int(length) > 8000000
            or "transfer-encoding" in request.headers
        ):
            return Response(status_code=413)
    if path.startswith(base) and path not in (
        base + "/login",
        base + "/health",
        base + "/live",
        base + "/ready",
    ):
        header = request.headers.get("authorization", "")
        if not header.startswith("Bearer "):
            return Response(status_code=401)
        token = header[7:]
        actor, expiry = sessions.get(token, (None, 0))
        if time.monotonic() > expiry:
            return Response(status_code=401)
        if actor.enroll_only and path not in {
            base + "/mfa/start",
            base + "/mfa/confirm",
            base + "/mfa",
            base + "/logout",
        }:
            return Response(status_code=403)
        if not access.allowed(("api", actor.workspace, actor.username), 300):
            return Response(status_code=429, headers={"Retry-After": "60"})
        workspace.set(actor.workspace)
        principal.set(actor)
        request.state.actor = actor.role
        request.state.username = actor.username
        request.state.token = token
    started = time.monotonic()
    response = await call_next(request)
    if path.startswith(base):
        request_id = secrets.token_hex(12)
        response.headers["X-Request-ID"] = request_id
        template = getattr(request.scope.get("route"), "path", "unknown")
        if hasattr(request.state, "username") and (
            request.method not in ("GET", "HEAD")
            or response.status_code >= 400
            or "/report/" in template
            or template.endswith("/reports/{rid}")
        ):
            target = request.scope.get("path_params", {}).get("sid", "")
            await asyncio.to_thread(
                access.record_request,
                principal.get(),
                request.method + " " + template,
                target if str(target).isdigit() else "",
                response.status_code,
            )
        telemetry.duration("api_response_start", time.monotonic() - started)
        telemetry.count(f"http_{response.status_code//100}xx_total")
        print(
            json.dumps(
                {
                    "route": template,
                    "request_id": request_id,
                    "method": request.method,
                    "status": response.status_code,
                    "ms": round((time.monotonic() - started) * 1000, 2),
                }
            ),
            flush=True,
        )
    response.headers["Server-Timing"] = f"api;dur={(time.monotonic()-started)*1000:.2f}"
    response.headers.update(
        {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
            "Content-Security-Policy": f"default-src 'self'; script-src 'self' {hashes}; frame-ancestors 'none'; object-src 'none'; base-uri 'none'",
        }
    )
    return response


@app.exception_handler(RequestValidationError)
async def invalid(request, error):
    return Response(
        '{"detail":"Invalid request fields"}', 422, media_type="application/json"
    )


@app.exception_handler(Exception)
async def failure(request, error):
    return Response('{"detail":"Operation failed"}', 500, media_type="application/json")


@app.post(base + "/login")
def login(data: access.Login):
    with auth_lock:
        now = time.monotonic()
        for token, (_, expiry) in list(sessions.items()):
            if expiry <= now:
                sessions.pop(token, None)
        name = data.username or data.role or "unknown"
        workspace.set(data.workspace)
        principal.set(Principal(data.workspace, name, "login", ()))
        if not access.allowed(("login",), 60) or not access.allowed(
            ("login", "local" if name == "admin" else data.workspace, name), 8
        ):
            raise HTTPException(429, "Wait one minute")
        try:
            user = access.identify(data, roles, policy)
            principal.set(user)
            with database() as db:
                enrolled = mfa.verify(db, user, data.code.get_secret_value().strip())
            if mfa.required and not enrolled:
                user = replace(user, enroll_only=True)
        except HTTPException:
            with database() as db:
                if db.execute(
                    "SELECT 1 FROM workspaces WHERE slug=?", (data.workspace,)
                ).fetchone():
                    access.audit(
                        db,
                        Principal(data.workspace, "anonymous", "viewer"),
                        "login.denied",
                        "",
                        401,
                    )
            raise
        with database() as db:
            access.audit(db, user, "login", "", 200)
        token = secrets.token_urlsafe(32)
        sessions[token] = (
            user,
            time.monotonic()
            + (300 if user.enroll_only else policy.session_minutes * 60),
        )
        return {"token": token, "enroll_only": user.enroll_only}


@app.post(base + "/logout")
def logout(request: Request):
    with auth_lock:
        sessions.pop(request.state.token, None)


@app.get(base + "/health")
def health():
    with database() as db:
        db.execute("SELECT 1")
    return {"database": "ready"}


@app.get(base + "/live")
def live():
    return {"live": True}


@app.get(base + "/ready")
def ready():
    try:
        with telemetry.timing("readiness"):
            health()
            if distributed:
                from redis import Redis

                with Redis.from_url(
                    os.environ["BROKER_URL"], socket_connect_timeout=2, socket_timeout=2
                ) as broker:
                    if not broker.ping():
                        raise RuntimeError()
    except Exception:
        raise HTTPException(503, "Service not ready")
    return {"ready": True}


@app.get(base + "/operations")
def operations(fmt: Literal["json", "csv"] = "json"):
    access.operator()
    return telemetry.download(fmt)


@app.get(base + "/settings")
def settings(request: Request):
    return dict(
        transport=request.url.scheme,
        certificate=(
            json.loads(os.getenv("VG_ACTIVE_CERT", "null"))
            if request.url.scheme == "https"
            else None
        ),
        role=request.state.actor,
        embedding=embed,
        chat=policy.model,
        workspace=workspace.get(),
        username=request.state.username,
        operator=principal.get().operator,
        named=request.state.username not in access.reserved,
        policy=policy.model_dump(),
        version=policy_version,
        models=preferences.models,
        context_ceiling=preferences.ceiling,
        provider=(
            "BGE"
            if distributed and os.getenv("EMBED_URL")
            else "Ollama" if embed else "disabled"
        ),
        configured_roles=(
            [k for k, v in roles.items() if v] if principal.get().operator else []
        ),
        risk_thresholds=CUTS,
        stack="postgres" if distributed else "sqlite",
        symbol_embeddings=navigation.semantic if distributed else False,
        modes=policy.available_modes(),
        deployed_modes=preferences.modes,
        max_upload=policy.upload_bytes,
    )


@app.put(base + "/settings")
def change_settings(data: preferences.Update, request: Request):
    global policy, policy_version
    access.operator()
    if (
        data.mode not in data.available_modes()
        or (data.model and data.model not in preferences.models)
        or data.context_chars > preferences.ceiling
    ):
        raise HTTPException(422, "Selection exceeds deployment settings")
    updated = preferences.Policy.model_validate(data.model_dump(exclude={"version"}))
    with auth_lock:
        with database() as db:
            if not db.execute(
                "UPDATE console_policy SET body=?,version=version+1 WHERE id=1 AND version=?",
                (updated.model_dump_json(), data.version),
            ).rowcount:
                raise HTTPException(409, "Settings changed. Reload before saving.")
        policy, policy_version = updated, data.version + 1
        for token, (actor, expiry) in list(sessions.items()):
            if (actor.role == "viewer" and not updated.allow_viewer) or (
                actor.role == "reviewer" and not updated.allow_reviewer
            ):
                sessions.pop(token, None)
            else:
                sessions[token] = (
                    actor,
                    min(expiry, time.monotonic() + updated.session_minutes * 60),
                )
    return settings(request)


@app.post(base + "/sessions/revoke")
def revoke_sessions(request: Request):
    access.operator()
    with auth_lock:
        for token in list(sessions):
            if token != request.state.token:
                sessions.pop(token, None)
    return {"revoked": True}


@app.get(base + "/services")
def service_status():
    with database() as db:
        db.execute("SELECT 1")
    status = {"PostgreSQL" if distributed else "SQLite": "reachable"}
    if distributed:
        from redis import Redis
        from .jobs import app as celery_app

        try:
            with Redis.from_url(
                os.environ["BROKER_URL"], socket_connect_timeout=2, socket_timeout=2
            ) as broker:
                status["Redis"] = "reachable" if broker.ping() else "no reply"
        except Exception:
            status["Redis"] = "unavailable"
        if status["Redis"] == "reachable":
            try:
                workers = celery_app.control.inspect(timeout=1).ping() or {}
                status["Celery"] = f"{len(workers)} worker replies"
            except Exception:
                status["Celery"] = "unavailable"
        else:
            status["Celery"] = "broker unavailable"
        try:
            with indexes.client() as client:
                client.get("/collections", timeout=3).raise_for_status()
            status["Qdrant"] = "reachable"
        except Exception:
            status["Qdrant"] = "unavailable"
        try:
            indexes.graph(os.getpid()).verify_connectivity()
            status["Neo4j"] = "reachable"
        except Exception:
            status["Neo4j"] = "unavailable"
    return {"as_of": int(time.time()), "services": status}


def require(request, allowed=("admin",)):
    if request.state.actor not in allowed:
        raise HTTPException(403, "Insufficient role")


def snapshot(db, sid):
    condition, args = principal.get().visible()
    row = db.execute(
        "SELECT * FROM snapshots s WHERE s.id=? AND " + condition, [sid, *args]
    ).fetchone()
    if not row:
        raise HTTPException(404, "Snapshot missing")
    if row["state"] != "COMPLETED":
        raise HTTPException(409, "Inventory unavailable")
    return dict(dict(row), inventory=json.loads(row["inventory"]))


@app.get(base + "/snapshots")
def listing():
    condition, args = principal.get().visible()
    with database() as db:
        return [
            dict(r)
            for r in db.execute(
                "SELECT id,name,revision,created,state,digest,origin,"
                "(SELECT COUNT(*) FROM records r WHERE r.snapshot=s.id AND r.kind='finding') AS finding_count "
                "FROM snapshots s WHERE " + condition + " ORDER BY id DESC",
                args,
            )
        ]


@app.post(base + "/snapshots", status_code=202)
async def upload(request: Request, name: str, revision: str):
    require(request)
    if not all(0 < len(x.strip()) <= 100 and x.isprintable() for x in (name, revision)):
        raise HTTPException(422, "Invalid labels")
    raw = await request.body()
    return queue_snapshot(name, revision, raw)


git_lock = asyncio.Lock()


def known_commit(repository, commit):
    with database() as db:
        row = db.execute(
            "SELECT id,state FROM snapshots WHERE owner=? AND name=? AND revision=? AND origin IS NOT NULL",
            (workspace.get(), repository, commit),
        ).fetchone()
        if row and row["state"] not in ("COMPLETED", "QUEUED", "PARSING"):
            raise HTTPException(
                409, "Remove the previous unsuccessful snapshot before retrying"
            )
        return row["id"] if row else None


@app.post(base + "/git", status_code=202)
async def import_git(source: GitSource, request: Request):
    require(request)
    if git_lock.locked():
        raise HTTPException(429, "Git download in progress")
    async with git_lock:
        commit, raw, existing = await acquire(
            source, known_commit, principal.get().operator
        )
        if existing is not None:
            return {"id": existing, "unchanged": True}
        return queue_snapshot(source.repository, commit, raw, source.model_dump_json())


def queue_snapshot(name, revision, raw, origin=None):
    if len(raw) > policy.upload_bytes:
        raise HTTPException(413, "Archive exceeds workspace upload limit")
    if distributed:
        try:
            with database() as db:
                db.execute("SELECT pg_advisory_xact_lock(-42)")
                if (
                    db.execute(
                        "SELECT count(*) AS n FROM jobs WHERE payload IS NOT NULL"
                    ).fetchone()["n"]
                    >= 8
                ):
                    raise HTTPException(429, "Upload queue full")
                sid = db.execute(
                    "INSERT INTO snapshots(owner,name,revision,digest,origin) VALUES(?,?,?,?,?) RETURNING id",
                    (workspace.get(), name, revision, digest(raw), origin),
                ).fetchone()["id"]
                enqueue(db, sid, "parse", raw)
            return {"id": sid}
        except UniqueViolation:
            raise HTTPException(409, "Revision already exists")
    if not slots.acquire(False):
        raise HTTPException(429, "Queue full")
    try:
        with database() as db:
            sid = db.execute(
                "INSERT INTO snapshots(owner,name,revision,digest,origin) VALUES(?,?,?,?,?)",
                (workspace.get(), name, revision, digest(raw), origin),
            ).lastrowid
        pool.submit(ingest, sid, raw).add_done_callback(lambda _: slots.release())
    except Exception as e:
        slots.release()
        if isinstance(e, sqlite3.IntegrityError):
            raise HTTPException(409, "Revision already exists")
        raise
    return {"id": sid}


route = base + "/snapshots/{sid}"
app.include_router(
    conversations.router(route, snapshot, lambda: policy, inference, sessions)
)


@app.get(route)
def detail(sid: int):
    with database() as db:
        row = snapshot(db, sid)
        state = "Local search"
        if distributed:
            indexed = db.execute(
                "SELECT collection,config,navigation FROM indexed i JOIN jobs j ON j.snapshot=i.snapshot WHERE i.snapshot=? AND j.action='index' AND j.state='COMPLETED'",
                (sid,),
            ).fetchone()
            state = "No index recorded"
            if indexed:
                state = (
                    "Index configuration matches"
                    if (indexed["collection"], indexed["config"], indexed["navigation"])
                    == (indexes.collection, indexes.config, navigation.collection)
                    else "Index configuration changed"
                )
        return dict(row, records=records(db, sid), index_status=state)


@app.get(route + "/findings/compare")
def compare_reports(sid: int, baseline: int):
    with database() as db:
        before = snapshot(db, baseline)
        after = snapshot(db, sid)
        if (
            sid <= baseline
            or before["name"] != after["name"]
            or bool(before["origin"]) != bool(after["origin"])
        ):
            raise HTTPException(
                422, "Choose an earlier import of this repository and source type"
            )
        result = compare_findings(records(db, baseline), records(db, sid))
        return dict(
            result,
            baseline=baseline,
            current=sid,
            previous_revision=before["revision"],
            revision=after["revision"],
        )


@app.get(route + "/findings")
def finding_list(
    sid: int,
    q: str = "",
    status: str = "",
    priority: str = "",
    cwe: str = "",
    active: bool | None = None,
    offset: int = 0,
    limit: int = 50,
):
    if offset < 0 or not 1 <= limit <= 200 or len(q) > 200:
        raise HTTPException(422, "Invalid filter or pagination")
    with database() as db:
        snapshot(db, sid)
        items = records(db, sid)
    rows = [
        f
        for f in items
        if f["kind"] == "finding"
        and (not status or f["status"] == status)
        and (not priority or f["priority"] == priority)
        and (not cwe or cwe.upper() in f.get("identifiers", []))
        and (active is None or f["active"] == active)
        and q.casefold()
        in " ".join(
            [f["path"], f["source"], f["title"], f["text"], *f.get("identifiers", [])]
        ).casefold()
    ]
    rows.sort(key=lambda f: (-f["risk"]["points"], f["path"], f["line"], f["key"]))
    return {
        "items": rows[offset : offset + limit],
        "total": len(rows),
        "offset": offset,
    }


@app.get(route + "/chunks")
def chunks(sid: int, q: str = "", language: str = "", offset: int = 0, limit: int = 50):
    if not 1 <= limit <= 200 or offset < 0 or len(q) > 200:
        raise HTTPException(422, "Invalid pagination or query")
    with database() as db:
        row = snapshot(db, sid)
    output = []
    count = 0
    for path, info in sorted(row["inventory"]["files"].items()):
        if language and language != info["language"]:
            continue
        for chunk in info.get("chunks", []):
            if (
                q.casefold()
                not in (path + " " + chunk["symbol"] + " " + chunk["type"]).casefold()
            ):
                continue
            if offset <= count < offset + limit:
                output.append(
                    dict(
                        chunk,
                        repository=row["name"],
                        snapshot=sid,
                        revision=row["revision"],
                        file_path=path,
                        language=info["language"],
                        imports=info["imports"],
                    )
                )
            count += 1
    return {"items": output, "total": count, "offset": offset}


@app.post(route + "/symbols")
def symbols(sid: int, query: str):
    if not distributed:
        raise HTTPException(409, "Distributed profile required")
    if not 1 <= len(query.strip()) <= 180:
        raise HTTPException(422, "Invalid search")
    with database() as db:
        inventory = snapshot(db, sid)["inventory"]
        if not db.execute(
            "SELECT 1 FROM jobs j JOIN indexed i ON i.snapshot=j.snapshot WHERE j.snapshot=? AND j.action='index' AND j.state='COMPLETED' AND i.navigation=?",
            (sid, navigation.collection),
        ).fetchone():
            raise HTTPException(409, "Wait for indexing or reindex this snapshot")
    if not any(navigation.labels(inventory)):
        return []
    try:
        return navigation.lookup(sid, inventory, query)
    except Exception:
        raise HTTPException(
            502, "Navigation index unavailable. Check services and reindex."
        )


@app.post(route + "/cancel")
def cancel(sid: int, request: Request):
    require(request)
    with database() as db:
        if distributed:
            job = db.execute(
                "UPDATE jobs SET generation=generation+1,state='CANCELLED',updated=now(),payload=NULL WHERE snapshot=? AND action IN ('parse','index') AND state IN ('QUEUED','RUNNING','SENT') RETURNING action",
                (sid,),
            ).fetchone()
            if not job:
                raise HTTPException(409, "Job ended")
            if job["action"] == "index":
                return {"state": "CANCELLED"}
        if not db.execute(
            "UPDATE snapshots SET state='CANCELLED' WHERE id=? AND state IN ('QUEUED','PARSING')",
            (sid,),
        ).rowcount:
            raise HTTPException(409, "Job ended")
        return {"state": "CANCELLED"}


@app.delete(route)
def delete(sid: int, request: Request):
    require(request)
    with database() as db:
        if (
            db.execute(
                "DELETE FROM snapshots WHERE id=? AND owner=?", (sid, workspace.get())
            ).rowcount
            and distributed
        ):
            enqueue(db, sid, "purge")


@app.post(route + "/records")
def add(sid: int, doc: dict, request: Request):
    require(request)
    if doc.get("version") == "2.1.0" and not policy.allow_sarif:
        raise HTTPException(403, "SARIF imports disabled for workspace")
    with database() as db:
        row = snapshot(db, sid)
        try:
            count = save(db, sid, doc, row)
            if count and distributed:
                enqueue(db, sid, "index")
            return {"added": count}
        except (
            TypeError,
            ValueError,
            IndexError,
            KeyError,
            AttributeError,
            OverflowError,
        ):
            raise HTTPException(
                422,
                "Invalid document. Check SARIF repository, revision, artifact hashes, package claims, rule indices and location ranges.",
            )


class Review(BaseModel):
    context: Context | None = None
    previous_id: int | None = Field(None, ge=0)
    status: Literal[
        "Potential",
        "Inconclusive",
        "Dismissed",
        "Resolved",
        "Accepted risk",
        "Evidence-supported",
    ]
    note: str = Field(min_length=1, max_length=1200)


@app.post(route + "/review/{key}")
def review(sid: int, key: str, data: Review, request: Request):
    require(request, ("admin", "reviewer"))
    note = clean(data.note.strip())
    if not note:
        raise HTTPException(422, "A review rationale is required")
    with database() as db:
        if not distributed:
            db.execute("BEGIN IMMEDIATE")
        sql = "SELECT body FROM records WHERE snapshot=? AND key=? AND kind='finding'"
        row = db.execute(
            sql + (" FOR UPDATE" if distributed else ""), (sid, key)
        ).fetchone()
        if not row:
            raise HTTPException(404, "Finding missing")
        prior = db.execute(
            "SELECT id,assessment FROM reviews WHERE snapshot=? AND key=? ORDER BY id DESC LIMIT 1",
            (sid, key),
        ).fetchone()
        if data.previous_id is not None and data.previous_id != (
            prior["id"] if prior else 0
        ):
            raise HTTPException(
                409, "Review changed. Refresh and check the latest decision."
            )
        item = dict(json.loads(row["body"]), key=key)
        annotate(db, [item])
        last = json.loads(prior["assessment"]) if prior and prior["assessment"] else {}
        context = data.context or Context.model_validate(last.get("context", {}))
        if context.checked_file_sha256:
            file = snapshot(db, sid)["inventory"]["files"][item["path"]]
            if file["hash"] != context.checked_file_sha256:
                raise HTTPException(422, "File does not match this snapshot")
        if data.status == "Evidence-supported" and not context.checked_file_sha256:
            raise HTTPException(
                422, "Review the matching source file before marking evidence supported"
            )
        if context.applicable_cve:
            refs = item["catalog"].get(context.applicable_cve, [])
            if (
                not context.checked_file_sha256
                or not any(not r["withdrawn"] for r in refs)
                or any(r["withdrawn"] and r["source"] == "nvd" for r in refs)
            ):
                raise HTTPException(
                    422,
                    "Applicability requires a checked file and active catalog reference",
                )
        risk = score(item, context)
        result = db.execute(
            "INSERT INTO reviews(snapshot,key,actor,status,note,assessment) VALUES(?,?,?,?,?,?) RETURNING id",
            (sid, key, request.state.username, data.status, note, json.dumps(risk)),
        ).fetchone()
        return {"id": result["id"], "risk": risk}


@app.get(base + "/jobs")
def jobs():
    user = principal.get()
    condition, args = user.visible()
    with database() as db:
        if distributed:
            if user.role == "admin":
                condition, args = "j.workspace=?", [user.workspace]
            else:
                condition = "j.workspace=s.owner AND " + condition
            return db.execute(
                "SELECT j.snapshot,j.action,j.generation,j.stage,j.units,j.total,j.state,j.attempts,j.updated,j.error,j.duration_ms FROM jobs j LEFT JOIN snapshots s ON s.id=j.snapshot WHERE "
                + condition
                + " ORDER BY j.updated DESC LIMIT 100",
                args,
            ).fetchall()
        return [
            dict(r)
            for r in db.execute(
                "SELECT id AS snapshot,state,'parse' AS action FROM snapshots s WHERE "
                + condition
                + " ORDER BY id DESC LIMIT 100",
                args,
            )
        ]


@app.get(base + "/jobs/history")
def job_history(before: int = 2**63 - 1):
    if not distributed:
        return []
    with database() as db:
        return [
            dict(r)
            for r in db.execute(
                "SELECT id,snapshot,action,generation,attempt,state,stage,duration_ms,error,recorded FROM job_events WHERE workspace=? AND id<? ORDER BY id DESC LIMIT 100",
                (workspace.get(), before),
            )
        ]


@app.get(base + "/jobs/events")
async def job_events(request: Request):
    async def changes():
        previous = None
        for _ in range(60):
            if (
                await request.is_disconnected()
                or sessions.get(request.state.token, ("", 0))[1] < time.monotonic()
            ):
                break
            current = json.dumps(jsonable_encoder(await asyncio.to_thread(jobs)))
            if current != previous:
                yield "event: jobs\ndata: " + current + "\n\n"
                previous = current
            else:
                yield ": heartbeat\n\n"
            await asyncio.sleep(3)

    return StreamingResponse(changes(), media_type="text/event-stream")


@app.get(base + "/metrics")
def metrics(request: Request):
    access.operator()
    if os.getenv("PROMETHEUS_ENABLED", "1") != "1":
        raise HTTPException(404, "Metrics disabled")
    lines = [f"vulngraph_{name} {value}" for name, value in telemetry.sample().items()]
    with database() as db:
        table = "jobs" if distributed else "snapshots"
        states = {}
        for row in db.execute(
            f"SELECT state,count(*) AS n FROM {table} GROUP BY state"
        ):
            state = re.sub("[^A-Z_]", "", row["state"].split(":")[0])
            states[state] = states.get(state, 0) + row["n"]
        for state, total in states.items():
            lines.append(f'vulngraph_jobs{{state="{state}"}} {total}')
        for name in ("records", "traces", "reviews", "snapshots"):
            count = db.execute(f"SELECT count(*) AS n FROM {name}").fetchone()["n"]
            lines.append(f"vulngraph_{name} {count}")
        for feed in db.execute(
            "SELECT source,last_success,last_error,enabled FROM feed ORDER BY source"
        ):
            labels = 'source="' + feed["source"] + '"'
            lines.append(
                f'vulngraph_feed_last_success_seconds{{{labels}}} {feed["last_success"] or 0}'
            )
            lines.append(
                f'vulngraph_feed_failed{{{labels}}} {int(bool(feed["last_error"]))}'
            )
            lines.append(f'vulngraph_feed_scheduled{{{labels}}} {feed["enabled"]}')
    return Response("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4")


@app.post(base + "/jobs/{sid}/retry")
def retry(sid: int, request: Request):
    require(request)
    with database() as db:
        if (
            not distributed
            or not db.execute(
                "UPDATE jobs SET generation=generation+1,state='QUEUED',stage='QUEUED',units=0,total=0,available=now(),updated=now(),attempts=0,error=NULL,duration_ms=NULL WHERE snapshot=? AND workspace=? AND state IN ('FAILED','CANCELLED') AND action IN ('purge','index')",
                (sid, workspace.get()),
            ).rowcount
        ):
            raise HTTPException(409, "Only failed purge and index jobs are retryable")
    return {"state": "QUEUED"}


@app.post(route + "/index", status_code=202)
def reindex(sid: int, request: Request):
    require(request)
    if not distributed:
        raise HTTPException(409, "Distributed profile required")
    with database() as db:
        db.execute("SELECT id FROM snapshots WHERE id=? FOR UPDATE", (sid,))
        snapshot(db, sid)
        enqueue(db, sid, "index")
    return {"state": "QUEUED"}


class Query(BaseModel):
    query: str = Field(min_length=1, max_length=400)
    mode: Literal[
        "sparse", "dense", "hybrid", "graph", "adaptive", "corrective", "reranked"
    ]
    experiment_id: research.ResearchID | None = None
    case_id: research.ResearchID | None = None
    disabled: set[research.Stage] = Field(default_factory=set)
    kind: Literal["finding", "knowledge", "all"] = "all"


@app.post(route + "/search")
def ask(sid: int, data: Query, request: Request):
    current = policy
    if data.mode not in current.available_modes():
        raise HTTPException(409, "Mode unavailable with current workspace settings")
    research.validate(data.mode, data.disabled, current.encoder())
    if not inference.acquire(False):
        raise HTTPException(429, "Search busy")
    try:
        with database() as db:
            row = snapshot(db, sid)
            items = records(db, sid)
            if (
                distributed
                and items
                and not db.execute(
                    "SELECT 1 FROM indexed i JOIN jobs j ON j.snapshot=i.snapshot WHERE i.snapshot=? AND i.config=? AND j.state='COMPLETED' AND j.action='index'",
                    (sid, indexes.config),
                ).fetchone()
            ):
                raise HTTPException(
                    409, "Index pending or outdated. Check jobs or reindex."
                )
            if not distributed and data.mode in ("adaptive", "corrective", "reranked"):
                raise HTTPException(409, "Distributed profile required")
        try:
            if distributed:
                trace = retrieval.search(
                    sid,
                    clean(data.query),
                    data.mode,
                    items,
                    data.kind,
                    model=current.model,
                    limit=current.context_chars,
                    encoder=current.encoder(),
                    disabled=data.disabled,
                )
            else:
                trace = search(
                    clean(data.query),
                    data.mode,
                    [x for x in items if data.kind == "all" or x["kind"] == data.kind],
                    model=current.model,
                    limit=current.context_chars,
                    encoder=current.encoder(),
                    disabled=data.disabled,
                )
        except Exception:
            raise HTTPException(
                502,
                "Check indexes, model availability, context size and response schema",
            )
        research.record(trace, row, items, current.context_chars, data.kind)
        trace.update(experiment_id=data.experiment_id, case_id=data.case_id)
        telemetry.observe(trace)
        with database() as db:
            db.execute(
                "INSERT INTO traces(snapshot,actor,body) VALUES(?,?,?)",
                (sid, request.state.username, json.dumps(trace)),
            )
        return trace
    finally:
        inference.release()


@app.get(route + "/history/export")
def export_traces(
    sid: int,
    request: Request,
    fmt: Literal["json", "csv"] = "json",
    before: int = QueryParam(2**63 - 1, ge=1, le=2**63 - 1),
    limit: int = QueryParam(50, ge=1, le=100),
):
    with database() as db:
        snapshot(db, sid)
        return trace_export.page(db, sid, request.state.username, before, limit, fmt)


@app.get(route + "/history")
def history(sid: int, request: Request):
    with database() as db:
        snapshot(db, sid)
        return [
            json.loads(r["body"])
            for r in db.execute(
                "SELECT body FROM traces WHERE snapshot=? AND actor=? ORDER BY rowid DESC LIMIT 50",
                (sid, request.state.username),
            )
        ]


@app.get(route + "/dependencies")
def dependency_review(sid: int):
    with database() as db:
        return package_review(db, snapshot(db, sid)["inventory"])


@app.post(route + "/advisories/{source}/{identifier}")
def pin_advisory(sid: int, source: str, identifier: str, request: Request):
    require(request)
    with database() as db:
        row = snapshot(db, sid)
        record = db.execute(
            "SELECT body FROM advisory WHERE source=? AND identifier=?",
            (source, identifier),
        ).fetchone()
        if not record:
            raise HTTPException(404, "Unknown advisory")
        item = json.loads(record["body"])
        if item["withdrawn"]:
            raise HTTPException(409, "Advisory withdrawn")
        citation = f"{source} | {item['modified']}"
        if source == "asvs":
            citation = f"OWASP ASVS 5.0.0, normalized excerpt, CC BY-SA 4.0 | {item['modified']}"
        summary = " ".join(
            [*item["aliases"], *item["cwes"], item["title"], item["description"]]
        )
        doc = {
            "id": identifier,
            "source": citation,
            "text": summary,
            "remediation": item["remediation"] or "",
        }
        count = save(db, sid, {"documents": [doc]}, row)
        if count and distributed:
            enqueue(db, sid, "index")
        return {"added": count}


@app.get(route + "/reports")
def report_history(sid: int):
    with database() as db:
        return [
            dict(r)
            for r in db.execute(
                "SELECT id,created,actor,format,scope,priority,size,digest FROM report_archive WHERE snapshot=? ORDER BY id DESC",
                (sid,),
            )
        ]


@app.get(route + "/reports/{rid}")
def saved_report(sid: int, rid: int):
    with database() as db:
        r = db.execute(
            "SELECT payload,format,digest FROM report_archive WHERE snapshot=? AND id=?",
            (sid, rid),
        ).fetchone()
        if not r:
            raise HTTPException(404, "Report unavailable")
        payload = bytes(r["payload"])
        if hashlib.sha256(payload).hexdigest() != r["digest"]:
            raise HTTPException(500, "Stored report digest mismatch")
        return Response(
            payload,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="assessment-{rid}.{r["format"]}"'
            },
        )


@app.delete(route + "/reports/{rid}")
def delete_report(sid: int, rid: int, request: Request):
    require(request)
    with database() as db:
        db.execute("DELETE FROM report_archive WHERE snapshot=? AND id=?", (sid, rid))
    return {"id": rid}


@app.post(route + "/report/{fmt}")
@app.get(route + "/report/{fmt}")
def report(
    sid: int,
    request: Request,
    fmt: Literal["json", "html", "md", "pdf", "sarif", "cdx", "preview"],
    queued: bool = False,
    scope: Literal["all", "active", "supported"] = "all",
    priority: Literal[
        "Critical", "High", "Medium", "Low", "Informational", "all"
    ] = "all",
):
    persist = request.method == "POST"
    if persist:
        require(request, ("admin", "reviewer"))
        if fmt == "preview":
            raise HTTPException(422, "Previews cannot be saved")
    if queued:
        if not distributed or not persist:
            raise HTTPException(409, "Use POST with PostgreSQL for background exports")
        from .exports import submit

        return {"job": submit(sid, request.state.username, fmt, scope, priority)}
    row = detail(sid)
    result = render(row, fmt, scope, priority)
    if not persist:
        return result
    with database() as db:
        if not distributed:
            db.execute("BEGIN IMMEDIATE")
        rid = archive(
            db, sid, row, request.state.username, result, fmt, scope, priority
        )
    return {"id": rid}


@app.get(route + "/report-jobs")
def report_jobs(sid: int):
    if not distributed:
        return []
    with database() as db:
        return [
            dict(row)
            for row in db.execute(
                "SELECT * FROM report_jobs WHERE snapshot=? ORDER BY id DESC LIMIT 50",
                (sid,),
            )
        ]


@app.post(route + "/report-jobs/{jid}/cancel")
def cancel_report(sid: int, jid: int, request: Request):
    require(request, ("admin", "reviewer"))
    if not distributed:
        raise HTTPException(409, "Distributed profile required")
    with database() as db:
        if not db.execute(
            "UPDATE report_jobs SET state='CANCELLED',updated=now() WHERE id=? AND snapshot=? AND state IN ('RUNNING','SENT','QUEUED')",
            (jid, sid),
        ).rowcount:
            raise HTTPException(409, "Report job already ended")
    return {"state": "CANCELLED"}


app.mount("/", StaticFiles(directory=webroot, html=True))

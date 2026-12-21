"""Account lifecycle and authorization. Workspace membership is fixed per session."""

import json
import time
from collections import deque
from datetime import datetime, timezone
from threading import Lock
from typing import Annotated, Literal

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError
from argon2.low_level import Type
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from .scope import Principal, principal
from .store import database, distributed

Name = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{0,47}$")]
Password = Annotated[SecretStr, Field(min_length=15, max_length=256)]
Role = Literal["admin", "reviewer", "viewer"]
reserved = {"admin", "reviewer", "viewer"}
hasher = PasswordHasher(type=Type.ID)
rate_lock = Lock()
windows = {}


def allowed(key, maximum):
    now = time.monotonic()
    with rate_lock:
        if len(windows) > 512:
            for k in list(windows):
                if windows[k][-1] <= now - 60:
                    del windows[k]
        bucket = windows.setdefault(key, deque())
        while bucket and bucket[0] <= now - 60:
            bucket.popleft()
        if len(bucket) >= maximum:
            return False
        bucket.append(now)
        return True


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def audit(db, user, action, target, status):
    db.execute(
        "INSERT INTO security_events(workspace,username,created,action,target,status) VALUES(?,?,?,?,?,?)",
        (user.workspace, user.username, timestamp(), action, str(target)[:160], status),
    )


def record_request(user, action, target, status):
    with database() as db:
        audit(db, user, action, target, status)


def operator():
    if not principal.get().operator:
        raise HTTPException(403, "Deployment operator required")


def administrator():
    p = principal.get()
    if p.role != "admin":
        raise HTTPException(403, "Workspace administrator required")
    return p


def authorize(request: Request):
    # FastAPI supplies the matched path parameters, including on child routers.
    raw = request.path_params.get("sid")
    if raw is None:
        return
    if not raw.isascii() or not raw.isdigit() or len(raw) > 19 or int(raw) > 2**63 - 1:
        raise HTTPException(404, "Snapshot missing")
    sid = int(raw)
    p = principal.get()
    with database() as db:
        if distributed and request.scope["route"].path.endswith("/jobs/{sid}/retry"):
            administrator()
            found = db.execute(
                "SELECT 1 FROM jobs WHERE snapshot=? AND workspace=?",
                (sid, p.workspace),
            ).fetchone()
        else:
            sql, args = p.visible()
            found = db.execute(
                "SELECT 1 FROM snapshots s WHERE s.id=? AND " + sql, [sid, *args]
            ).fetchone()
        if not found:
            raise HTTPException(404, "Snapshot missing")


class Login(BaseModel):
    code: SecretStr = Field(default=SecretStr(""), max_length=64)
    workspace: Name = "local"
    username: Name | None = None
    role: Role | None = None
    password: SecretStr = Field(max_length=256)


def identify(data, roles, policy):
    name = data.username or data.role
    if not name:
        raise HTTPException(401, "Login failed")
    with database() as db:
        exists = db.execute(
            "SELECT 1 FROM workspaces WHERE slug=?", (data.workspace,)
        ).fetchone()
        record = db.execute(
            "SELECT * FROM accounts WHERE workspace=? AND username=?",
            (data.workspace, name),
        ).fetchone()
    operator_login = name == "admin"
    if name in reserved:
        encoded = roles[name]
        role = name
        grants = None
        enabled = operator_login or data.workspace == "local"
    elif record:
        encoded = record["password_hash"]
        role = record["role"]
        grants = json.loads(record["repositories"])
        enabled = bool(record["enabled"])
    else:
        encoded = None
        role = "viewer"
        grants = None
        enabled = False
    try:
        hasher.verify(encoded or roles["admin"], data.password.get_secret_value())
    except (VerificationError, InvalidHashError):
        enabled = False
    if (
        not (enabled and encoded and exists)
        or (role == "reviewer" and not policy.allow_reviewer)
        or (role == "viewer" and not policy.allow_viewer)
    ):
        raise HTTPException(401, "Login failed")
    return Principal(
        data.workspace,
        name,
        role,
        None if grants is None else tuple(grants),
        operator_login,
    )


class Workspace(BaseModel):
    slug: Name


class Membership(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Role
    enabled: bool
    repositories: list[str] | None = Field(max_length=100)

    @field_validator("repositories")
    @classmethod
    def grants(cls, value):
        if value is not None:
            if any(not x.isprintable() or not x.strip() or len(x) > 100 for x in value):
                raise ValueError("Invalid repository")
            return sorted(set(value))
        return None


class Create(Membership):
    username: Name
    password: Password


class Edit(Membership):
    version: int = Field(ge=1)
    password: Password | None = None


class Change(BaseModel):
    current: SecretStr = Field(max_length=256)
    password: Password


def revoke(sessions, owner, name, keep=None):
    for token, (p, _) in list(sessions.items()):
        if p.workspace == owner and p.username == name and token != keep:
            sessions.pop(token, None)


def router(sessions, lock):
    api = APIRouter(prefix="/api/v1")

    def visible_session(owner, other):
        return owner.workspace == other.workspace and (
            owner.username == other.username
            or owner.operator
            or (owner.role == "admin" and other.role != "admin")
        )

    @api.get("/sessions")
    def active_sessions():
        user = principal.get()
        with lock:
            now = time.monotonic()
            return [
                dict(
                    id=other.session_id,
                    username=other.username,
                    role=other.role,
                    current=user.session_id == other.session_id,
                    seconds_left=int(expiry - now),
                )
                for other, expiry in sessions.values()
                if expiry > now and visible_session(user, other)
            ]

    @api.delete("/sessions/{session_id}")
    def end_session(session_id: str):
        user = principal.get()
        if user.session_id == session_id:
            raise HTTPException(409, "Use sign out for the current session")
        with lock:
            for token, (other, _) in list(sessions.items()):
                if other.session_id == session_id and visible_session(user, other):
                    with database() as db:
                        audit(db, user, "session.revoke", other.username, 200)
                    sessions.pop(token, None)
                    return {"revoked": True}
        raise HTTPException(404, "Session unavailable")

    @api.get("/workspaces")
    def workspaces():
        operator()
        with database() as db:
            return [
                dict(r)
                for r in db.execute("SELECT slug,created FROM workspaces ORDER BY slug")
            ]

    @api.post("/workspaces", status_code=201)
    def add_workspace(data: Workspace):
        operator()
        with database() as db:
            if not db.execute(
                "INSERT INTO workspaces(slug,created) VALUES(?,?) ON CONFLICT(slug) DO NOTHING",
                (data.slug, timestamp()),
            ).rowcount:
                raise HTTPException(409, "Workspace already exists")
            audit(db, principal.get(), "workspace.create", data.slug, 201)
        return data

    @api.get("/users")
    def users():
        p = administrator()
        with database() as db:
            return [
                dict(
                    dict(r),
                    repositories=json.loads(r["repositories"]),
                    enabled=bool(r["enabled"]),
                )
                for r in db.execute(
                    "SELECT username,role,enabled,version,repositories FROM accounts WHERE workspace=? ORDER BY username",
                    (p.workspace,),
                )
            ]

    def manage(name, data):
        p = administrator()
        if name in reserved or name == p.username:
            raise HTTPException(403, "Reserved or current account")
        if data.role == "admin" and data.repositories is not None:
            raise HTTPException(422, "Administrators require workspace access")
        with lock:
            with database() as db:
                current = db.execute(
                    "SELECT role,version FROM accounts WHERE workspace=? AND username=?",
                    (p.workspace, name),
                ).fetchone()
                if not p.operator and (
                    data.role == "admin" or (current and current["role"] == "admin")
                ):
                    raise HTTPException(
                        403, "Only the deployment operator manages administrators"
                    )
                values = (data.role, int(data.enabled), json.dumps(data.repositories))
                if isinstance(data, Create):
                    if current:
                        raise HTTPException(409, "Account already exists")
                    db.execute(
                        "INSERT INTO accounts(role,enabled,repositories,workspace,username,password_hash) VALUES(?,?,?,?,?,?)",
                        (
                            *values,
                            p.workspace,
                            name,
                            hasher.hash(data.password.get_secret_value()),
                        ),
                    )
                    action = "account.create"
                else:
                    if not current or current["version"] != data.version:
                        raise HTTPException(409, "Reload accounts before editing")
                    new_hash = (
                        hasher.hash(data.password.get_secret_value())
                        if data.password
                        else None
                    )
                    if not db.execute(
                        "UPDATE accounts SET role=?,enabled=?,repositories=?,password_hash=COALESCE(?,password_hash),version=version+1 WHERE workspace=? AND username=? AND version=?",
                        (*values, new_hash, p.workspace, name, data.version),
                    ).rowcount:
                        raise HTTPException(409, "Account changed")
                    action = "account.update"
                    if distributed:
                        db.execute(
                            "UPDATE report_jobs SET state='CANCELLED',updated=now() WHERE actor=? AND state IN ('QUEUED','SENT','RUNNING')",
                            (name,),
                        )
                    if new_hash:
                        audit(db, p, "password.reset", name, 200)
                audit(db, p, action, name, 200)
            revoke(sessions, p.workspace, name)
        return {"username": name}

    @api.post("/users")
    def add(data: Create):
        return manage(data.username, data)

    @api.put("/users/{name}")
    def edit(name: str, data: Edit):
        return manage(name, data)

    @api.post("/password")
    def password(data: Change, request: Request):
        p = principal.get()
        if p.username in reserved:
            raise HTTPException(
                403, "Deployment credentials are managed outside the console"
            )
        if not allowed(("password", p.workspace, p.username), 5):
            raise HTTPException(429, "Wait one minute")
        with lock:
            with database() as db:
                row = db.execute(
                    "SELECT password_hash FROM accounts WHERE workspace=? AND username=?",
                    (p.workspace, p.username),
                ).fetchone()
                try:
                    hasher.verify(row["password_hash"], data.current.get_secret_value())
                except (InvalidHashError, VerificationError):
                    raise HTTPException(403, "Current password rejected")
                db.execute(
                    "UPDATE accounts SET password_hash=?,version=version+1 WHERE workspace=? AND username=?",
                    (
                        hasher.hash(data.password.get_secret_value()),
                        p.workspace,
                        p.username,
                    ),
                )
                audit(db, p, "password.change", p.username, 200)
            revoke(sessions, p.workspace, p.username, request.state.token)
        return {"updated": True}

    @api.get("/audit")
    def events(before: int | None = None):
        p = administrator()
        with database() as db:
            return [
                dict(r)
                for r in db.execute(
                    "SELECT id,username,created,action,target,status FROM security_events WHERE workspace=? AND id<? ORDER BY id DESC LIMIT 100",
                    (p.workspace, before if before is not None else 2**63 - 1),
                )
            ]

    return api

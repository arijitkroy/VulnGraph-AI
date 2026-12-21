"""TOTP enrollment and one-use recovery codes. The deployment admin has one identity."""

import hashlib
import json
import os
import secrets
import time

import pyotp
from cryptography.fernet import Fernet, InvalidToken
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field, SecretStr

from . import access
from .scope import principal
from .store import database, distributed

required = os.getenv("MFA_REQUIRED", "0") == "1"
key = os.getenv("MFA_KEY")
vault = Fernet(key.encode("ascii")) if key else None
if required and not vault:
    raise RuntimeError("MFA_REQUIRED needs MFA_KEY")


def identity(user):
    return ("local" if user.operator else user.workspace, user.username)


def read(db, user, lock=False):
    return db.execute(
        "SELECT secret,last_step,recovery FROM factors WHERE workspace=? AND username=?"
        + (" FOR UPDATE" if distributed and lock else ""),
        identity(user),
    ).fetchone()


def digest(code):
    return hashlib.sha256(code.encode("ascii")).hexdigest()


def fail():
    raise HTTPException(401, "Login or second factor rejected")


def encode(user, seed, session=None):
    return vault.encrypt(json.dumps([*identity(user), session, seed]).encode()).decode()


def decode(user, token, session=None):
    if not vault:
        raise HTTPException(503, "MFA encryption key unavailable")
    try:
        owner, name, binding, seed = json.loads(
            vault.decrypt(token.encode(), ttl=300 if session else None)
        )
    except InvalidToken:
        raise HTTPException(403, "Enrollment expired or MFA key unavailable")
    if (owner, name) != identity(user) or binding != session:
        raise HTTPException(403, "Invalid enrollment")
    return seed


def step(seed, code, last):
    now = int(time.time()) // 30
    otp = pyotp.TOTP(seed)
    for candidate in (now, now - 1, now + 1):
        if candidate > last and secrets.compare_digest(otp.at(candidate * 30), code):
            return candidate
    return None


def verify(db, user, code):
    """Called under the authentication lock. Return False only for an unenrolled identity."""
    row = read(db, user, True)
    if not row:
        return False
    if not code or not code.isascii():
        fail()
    hashes = json.loads(row["recovery"])
    if len(code) == 6:
        counter = step(decode(user, row["secret"]), code, row["last_step"])
        if counter is None:
            fail()
        db.execute(
            "UPDATE factors SET last_step=? WHERE workspace=? AND username=?",
            (counter, *identity(user)),
        )
    else:
        match = next(
            (v for v in hashes if secrets.compare_digest(v, digest(code))), None
        )
        if not match:
            fail()
        hashes.remove(match)
        db.execute(
            "UPDATE factors SET recovery=? WHERE workspace=? AND username=?",
            (json.dumps(hashes), *identity(user)),
        )
        access.audit(db, user, "mfa.recovery", "", 200)
    return True


class Password(BaseModel):
    password: SecretStr = Field(max_length=256)


class Confirm(BaseModel):
    enrollment: str = Field(max_length=2048)
    code: str = Field(pattern=r"^[0-9]{6}$")


class Disable(Password):
    code: SecretStr = Field(max_length=64)


def router(sessions, lock, roles, policy):
    api = APIRouter(prefix="/api/v1/mfa")

    def check(request, password=None):
        user = principal.get()
        if not vault:
            raise HTTPException(409, "Configure MFA_KEY before enrollment")
        if sessions.get(request.state.token, (None, 0))[1] <= time.monotonic():
            fail()
        if not access.allowed(("mfa", *identity(user)), 8):
            raise HTTPException(429, "Wait one minute")
        if password is not None:
            access.identify(
                access.Login(
                    workspace=user.workspace, username=user.username, password=password
                ),
                roles,
                policy(),
            )
        return user

    def revoke_all(user):
        for token, (other, _) in list(sessions.items()):
            if identity(other) == identity(user):
                sessions.pop(token, None)

    @api.get("")
    def status():
        user = principal.get()
        with database() as db:
            row = read(db, user)
        return dict(
            available=bool(vault),
            required=required,
            enabled=bool(row),
            remaining=len(json.loads(row["recovery"])) if row else 0,
        )

    @api.post("/start")
    def start(data: Password, request: Request):
        with lock:
            user = check(request, data.password)
            with database() as db:
                if read(db, user):
                    raise HTTPException(409, "MFA already enabled")
            seed = pyotp.random_base32()
            return dict(secret=seed, enrollment=encode(user, seed, user.session_id))

    @api.post("/confirm")
    def confirm(data: Confirm, request: Request):
        with lock:
            user = check(request)
            seed = decode(user, data.enrollment, user.session_id)
            counter = step(seed, data.code, -1)
            if counter is None:
                raise HTTPException(422, "Incorrect code. Check the device clock.")
            recovery = [secrets.token_hex(16) for _ in range(8)]
            with database() as db:
                if not db.execute(
                    "INSERT INTO factors(workspace,username,secret,last_step,recovery) VALUES(?,?,?,?,?) ON CONFLICT(workspace,username) DO NOTHING",
                    (
                        *identity(user),
                        encode(user, seed),
                        counter,
                        json.dumps([digest(v) for v in recovery]),
                    ),
                ).rowcount:
                    raise HTTPException(409, "MFA already enabled")
                access.audit(db, user, "mfa.enable", "", 200)
            revoke_all(user)
            return dict(recovery=recovery)

    @api.post("/disable")
    def disable(data: Disable, request: Request):
        with lock:
            user = check(request, data.password)
            with database() as db:
                if not verify(db, user, data.code.get_secret_value().strip()):
                    raise HTTPException(409, "MFA not enabled")
                db.execute(
                    "DELETE FROM factors WHERE workspace=? AND username=?",
                    identity(user),
                )
                access.audit(db, user, "mfa.disable", "", 200)
            revoke_all(user)
            return dict(disabled=True)

    return api

"""Create a private Compose configuration without echoing credentials."""

from getpass import getpass
from pathlib import Path
import secrets, os
from argon2 import PasswordHasher
from cryptography.fernet import Fernet

target = Path(".env")
if target.exists():
    raise SystemExit(
        "Existing .env preserved. Rename it or merge configuration manually."
    )
value = getpass("New admin password (minimum 14 characters): ")
if len(value) < 14 or value != getpass("Confirm password: "):
    raise SystemExit("Password too short or mismatched.")
lines = ["ADMIN_HASH='" + PasswordHasher().hash(value) + "'"]
lines.append("MFA_KEY=" + Fernet.generate_key().decode("ascii"))
for key in (
    "POSTGRES_ROOT_PASSWORD",
    "DB_PASSWORD",
    "API_DB_PASSWORD",
    "WORKER_DB_PASSWORD",
    "REDIS_PASSWORD",
    "GRAPH_PASSWORD",
    "VECTOR_KEY",
):
    lines.append(key + "=" + secrets.token_hex(32))
with os.fdopen(
    os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w"
) as file:
    file.write("\n".join(lines) + "\n")

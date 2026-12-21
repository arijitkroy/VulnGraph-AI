"""Append missing deployment secrets without replacing any configured credentials."""

import os
from pathlib import Path
import re
import secrets
from cryptography.fernet import Fernet

target = Path(".env")
if not target.is_file() or target.is_symlink():
    raise SystemExit("Expected an existing regular .env file in the project root")
with target.open("r+", encoding="utf-8-sig") as stream:
    current = stream.read()
    additions = []
    for name in ("API_DB_PASSWORD", "WORKER_DB_PASSWORD", "MFA_KEY"):
        entries = re.findall(
            r"(?m)^[ \t]*(?:export[ \t]+)?" + name + r"[ \t]*=([^\n]*)", current
        )
        if entries:
            if len(entries) != 1 or entries[0].strip() in {"", "''", '""'}:
                raise SystemExit(f"Resolve empty or repeated {name} before upgrading")
            continue
        value = (
            Fernet.generate_key().decode("ascii")
            if name == "MFA_KEY"
            else secrets.token_hex(32)
        )
        additions.append(name + "=" + value)
    if additions:
        stream.seek(0, os.SEEK_END)
        stream.write("\n" + "\n".join(additions) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
print(f"Added {len(additions)} missing entries. Existing credentials preserved.")

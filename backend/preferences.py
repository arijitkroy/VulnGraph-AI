"""Local workspace policy. Deployment variables bound the selectable providers."""

import os
from pydantic import BaseModel, ConfigDict, Field
from .evidence import chat, embed
from .store import database, distributed

models = list(
    dict.fromkeys(
        m.strip()
        for m in [chat or "", *os.getenv("CHAT_MODELS", "").split(",")]
        if m.strip()
    )
)
modes = (
    ["sparse", "graph"]
    + (["dense", "hybrid"] if embed else [])
    + (["adaptive", "corrective", "reranked"] if distributed else [])
)
ceiling = max(512, min(24000, int(os.getenv("CONTEXT_CHARS", "10000"))))


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    label: str = Field(
        default="local", min_length=1, max_length=70, pattern=r"^[^\x00-\x1f]+$"
    )
    mode: str = "adaptive" if distributed else "sparse"
    model: str = chat or ""
    context_chars: int = Field(default=ceiling, ge=512, le=24000)
    history_turns: int = Field(default=3, ge=0, le=8)
    upload_bytes: int = Field(default=8000000, ge=100000, le=8000000)
    session_minutes: int = Field(default=60, ge=5, le=60)
    allow_reviewer: bool = True
    allow_viewer: bool = True
    allow_sarif: bool = True
    query_embeddings: bool = True

    def available_modes(self):
        return [
            mode
            for mode in modes
            if self.query_embeddings or mode not in ("dense", "hybrid")
        ]

    def encoder(self):
        return embed if self.query_embeddings else None


class Update(Policy):
    version: int = Field(ge=0)


def load():
    with database() as db:
        row = db.execute(
            "SELECT body,version FROM console_policy WHERE id=1"
        ).fetchone()
    policy = Policy.model_validate_json(row["body"])
    if policy.model not in models:
        policy.model = ""
    if policy.mode not in policy.available_modes():
        policy.mode = "sparse"
    policy.context_chars = min(policy.context_chars, ceiling)
    return policy, row["version"]

"""Per-request retrieval controls and evidence provenance."""

import hashlib
import json
import os
from typing import Literal, Annotated
from pydantic import Field
from fastapi import HTTPException
from .resources import memory_pressure
from .store import distributed

ResearchID = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,47}$")]
Stage = Literal["sparse", "dense", "graph", "rerank", "decompose", "correct", "boost"]


def validate(mode, disabled, encoder):
    if not distributed and set(disabled) - {"sparse", "dense", "graph"}:
        raise HTTPException(422, "Advanced controls require the distributed profile")
    sparse = mode != "dense" and "sparse" not in disabled
    dense = encoder and mode != "sparse" and "dense" not in disabled
    if not (sparse or dense):
        raise HTTPException(
            422, "Keep at least one available retrieval channel enabled"
        )


def record(trace, row, items, budget, kind):
    lookup = {x["key"]: x for x in items}
    corpus = sorted(
        (x["key"], x.get("status"), x.get("priority"), x.get("risk", {}).get("points"))
        for x in items
        if kind == "all" or x["kind"] == kind
    )
    trace.update(
        corpus_sha256=hashlib.sha256(
            json.dumps(corpus, separators=(",", ":")).encode()
        ).hexdigest(),
        corpus_size=len(corpus),
        schema_version=1,
        snapshot_digest=row["digest"],
        budget=budget,
        kind=kind,
        profile="postgres" if distributed else "sqlite",
        model_revision=os.getenv("MODEL_REVISION", "1"),
        container_working_set_ratio=memory_pressure(),
        characters=sum(map(len, trace["context"])),
    )
    trace.setdefault("strategy", trace["mode"])
    for rank, (hit, excerpt) in enumerate(
        zip(trace["hits"], trace["context"], strict=True), 1
    ):
        item = lookup.get(hit.get("key"), {})
        hit.update(
            rank=rank,
            record_kind=item.get("kind", trace["mode"]),
            excerpt_sha256=hashlib.sha256(excerpt.encode()).hexdigest(),
            characters=len(excerpt),
        )
        if item:
            hit.update(source=item["source"], status=item.get("status"))
            if item["kind"] == "finding":
                hit.update(
                    path=item.get("path"),
                    line=item.get("line"),
                    references=item.get("identifiers", []),
                    priority=item.get("priority"),
                )

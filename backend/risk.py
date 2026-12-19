"""Transparent local prioritization for imported findings only."""

import os
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field

CUTS = tuple(int(v) for v in os.getenv("RISK_THRESHOLDS", "10,25,45,80").split(","))
if (
    len(CUTS) != 4
    or tuple(sorted(set(CUTS))) != CUTS
    or not 0 < CUTS[0] < CUTS[-1] <= 100
):
    raise ValueError("RISK_THRESHOLDS requires four ascending integers in 1..100")
BANDS = ("Informational", "Low", "Medium", "High", "Critical")


class Context(BaseModel):
    model_config = ConfigDict(extra="forbid")
    exposure: Literal["unknown", "isolated", "internal", "external"] = "unknown"
    criticality: Literal["unknown", "standard", "important", "essential"] = "unknown"
    reachability: Literal["unknown", "unreachable", "reachable"] = "unknown"
    applicable_cve: str | None = Field(
        None, pattern=r"^CVE-\d{4}-\d{4,}$", max_length=48
    )
    checked_file_sha256: str | None = Field(None, pattern=r"^[a-f0-9]{64}$")


def score(item, context):
    claims = item.get("validation", {})
    strength = "legacy"
    evidence = 0
    if item.get("locations"):
        evidence, strength = 5, "Inventory line range checked"
        if claims.get("archive_matched") or item["locations"][0]["hash_matched"]:
            evidence, strength = 8, "Scanner supplied matching content hash"
    if context.checked_file_sha256:
        evidence, strength = 14, "Reviewer supplied matching file hash"
    references = item["catalog"].get(context.applicable_cve, [])
    kev = any(r["source"] == "kev" and not r["withdrawn"] for r in references)
    rejected = any(r["source"] == "nvd" and r["withdrawn"] for r in references)
    factors = {
        "Scanner level": {"none": 0, "note": 8, "warning": 24, "error": 40}[
            item["level"]
        ],
        "Exposure": {"internal": 7, "external": 14}.get(context.exposure, 0),
        "Criticality": {"important": 6, "essential": 12}.get(context.criticality, 0),
        "Reachability": 10 if context.reachability == "reachable" else 0,
        "Evidence": evidence,
        "Applicable CISA KEV entry": 10 if kev and not rejected else 0,
    }
    total = sum(factors.values())
    return dict(
        model="review-v1",
        points=total,
        band=BANDS[sum(total >= cut for cut in CUTS)],
        thresholds=CUTS,
        factors=factors,
        evidence=strength,
        unknown=[
            field for field, value in context.model_dump().items() if value == "unknown"
        ],
        kev_confirmed=kev and not rejected,
        context=context.model_dump(),
    )

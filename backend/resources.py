"""Bounded settings shared by the API and prefork workers."""

import os
from pathlib import Path


def limit(name, default, low, high):
    value = int(os.getenv(name, str(default)))
    if not low <= value <= high:
        raise ValueError(f"{name} must be between {low} and {high}")
    return value


batch_size = limit("EMBED_BATCH_SIZE", 24, 1, 64)
timeout = limit("INFERENCE_TIMEOUT", 60, 5, 600)
job_limit = limit("JOB_TIMEOUT", 900, 120, 3600)
dispatch_limit = limit("DISPATCH_LIMIT", 4, 1, 24)
graph_limit = limit("GRAPH_NEIGHBORS", 30, 1, 100)
concurrency = limit("WORKER_CONCURRENCY", 1, 1, 4)
keep_alive = limit("MODEL_KEEP_ALIVE", 0, 0, 600)


def memory_pressure():
    """Return cgroup v2 working set ratio if a finite container cap is available."""
    root = Path("/sys/fs/cgroup")
    try:
        ceiling = int((root / "memory.max").read_text())
        usage = int((root / "memory.current").read_text())
        stats = dict(
            line.split() for line in (root / "memory.stat").read_text().splitlines()
        )
        return max(0, usage - int(stats.get("inactive_file", 0))) / max(1, ceiling)
    except (OSError, ValueError):
        return None

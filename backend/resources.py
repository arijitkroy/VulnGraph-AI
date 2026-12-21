"""Bounded settings shared by the API and prefork workers."""

import os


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

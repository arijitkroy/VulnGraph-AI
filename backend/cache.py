"""Process-local LRU caches. Never retain prompt strings or model answers."""

import hashlib, math, time, threading
from collections import OrderedDict, Counter
from .resources import batch_size, limit
from .scope import workspace
from .telemetry import timing

ttl = limit("CACHE_TTL", 120, 0, 3600)


class Cache:
    def __init__(self, size):
        self.size = size
        self.entries = OrderedDict()
        self.lock = threading.Lock()
        self.counts = Counter()

    def get(self, key):
        with self.lock:
            pair = self.entries.pop(key, None)
            if pair and pair[0] > time.monotonic():
                self.entries[key] = pair
                self.counts["hits"] += 1
                return pair[1]
            self.counts["misses"] += 1
        return None

    def put(self, key, value):
        if not ttl or not self.size:
            return
        with self.lock:
            self.entries[key] = (time.monotonic() + ttl, value)
            self.entries.move_to_end(key)
            while len(self.entries) > self.size:
                self.entries.popitem(last=False)

    def stats(self):
        with self.lock:
            return dict(self.counts, capacity=self.size, entries=len(self.entries))


vectors = Cache(limit("EMBED_CACHE", 256, 0, 2048))
queries = Cache(limit("QUERY_CACHE", 128, 0, 2048))


def fingerprint(text):
    return hashlib.sha256(text.encode()).digest()


def encode(texts, model, provider):
    keys = [(workspace.get(), model, fingerprint(text)) for text in texts]
    values = {key: vectors.get(key) for key in dict.fromkeys(keys)}
    missing = list(
        {key: text for key, text in zip(keys, texts) if values[key] is None}.items()
    )
    for start in range(0, len(missing), batch_size):
        batch = missing[start : start + batch_size]
        with timing("embedding"):
            result = provider([text for _, text in batch])
        if len(result) != len(batch):
            raise ValueError("Embedding count mismatch")
        for (key, _), vector in zip(batch, result):
            if not 0 < len(vector) <= 16384 or not all(
                math.isfinite(x) for x in vector
            ):
                raise ValueError("Invalid vector")
            values[key] = vector
            vectors.put(key, vector)
    if len({len(v) for v in values.values()}) > 1:
        raise ValueError("Embedding dimensions changed")
    return [values[key] for key in keys]

"""Incremental Qdrant directory of declarations, separate from imported evidence."""

import os, uuid, hashlib, re
from .resources import batch_size
from .indexes import client, config, scope, sparse, dense, selector, embed

semantic = bool(embed and os.getenv("EMBED_SYMBOLS") == "1")
collection = (
    "navigation_" + config.replace("-", "_") + ("_dense" if semantic else "_terms")
)
base = "/collections/" + collection


def labels(inventory):
    for path, file in inventory["files"].items():
        for chunk in file.get("chunks", []):
            if (
                chunk["part"]
                or chunk["symbol"] == "<module>"
                or chunk["type"] == "dependency"
            ):
                continue
            tokens = re.sub(r"([a-z])([A-Z])", r"\1 \2", chunk["symbol"]).replace(
                "_", " "
            )
            text = " ".join(
                (
                    file["language"],
                    chunk["type"],
                    chunk["symbol"],
                    tokens,
                    re.sub(r"[/_.-]", " ", path),
                )
            )
            key = hashlib.sha256(text.encode()).hexdigest()
            yield key, text, dict(
                path=path,
                language=file["language"],
                symbol=chunk["symbol"],
                type=chunk["type"],
                line=chunk["start_line"],
                chunk=chunk["id"],
            )


def point(sid, key):
    return str(uuid.uuid5(uuid.NAMESPACE_URL, scope(sid) + ":nav:" + key))


def sync(sid, inventory, progress):
    unique = {key: text for key, text, _ in labels(inventory)}
    if not unique:
        return
    prior = inventory.get("baseline")
    with client() as c:
        exists = c.get(base)
        if exists.status_code != 404:
            exists.raise_for_status()
        ready = exists.status_code == 200
        keys = list(unique)
        for n in range(0, len(keys), batch_size):
            progress("SYMBOLS", n, len(keys))
            batch = keys[n : n + batch_size]
            known = {}
            if ready:
                ids = [
                    point(snapshot, key)
                    for snapshot in (sid, prior)
                    if snapshot
                    for key in batch
                ]
                rows = (
                    c.post(
                        base + "/points",
                        json={"ids": ids, "with_payload": False, "with_vector": True},
                    )
                    .raise_for_status()
                    .json()["result"]
                )
                known = {row["id"]: row["vector"] for row in rows}
            pending = [key for key in batch if point(sid, key) not in known]
            if not pending:
                continue
            fresh = [
                key for key in pending if not prior or point(prior, key) not in known
            ]
            vectors = (
                dict(zip(fresh, dense([unique[k] for k in fresh]), strict=True))
                if fresh and semantic
                else {}
            )
            points = []
            for key in pending:
                vector = known.get(point(prior, key)) if prior else None
                if vector is None:
                    vector = {"terms": sparse(unique[key])}
                    if semantic:
                        vector["semantic"] = vectors[key]
                points.append(
                    dict(
                        id=point(sid, key),
                        vector=vector,
                        payload=dict(scope=scope(sid), key=key),
                    )
                )
            if not ready:
                schema = (
                    {
                        "semantic": {
                            "size": len(points[0]["vector"]["semantic"]),
                            "distance": "Cosine",
                        }
                    }
                    if semantic
                    else {}
                )
                response = c.put(
                    base,
                    json={
                        "vectors": schema,
                        "sparse_vectors": {"terms": {"modifier": "idf"}},
                    },
                )
                if response.status_code != 409:
                    response.raise_for_status()
                ready = True
            c.put(
                base + "/points?wait=true", json={"points": points}
            ).raise_for_status()

    progress("SYMBOLS", len(keys), len(keys))


def lookup(sid, inventory, query):
    if not sparse(query)["indices"]:
        return []
    scores = {}
    with client() as c:
        for field, vector in [
            ("terms", sparse(query)),
            ("semantic", dense([query])[0] if semantic else None),
        ]:
            if not vector:
                continue
            result = (
                c.post(
                    base + "/points/query",
                    json={
                        "using": field,
                        "query": vector,
                        "filter": selector(sid),
                        "with_payload": True,
                        "limit": 30,
                        "score_threshold": 0.25 if field == "semantic" else 0,
                    },
                )
                .raise_for_status()
                .json()
            )
            for rank, row in enumerate(result["result"]["points"]):
                key = row["payload"]["key"]
                scores[key] = scores.get(key, 0) + 1 / (61 + rank)
    hits = [
        dict(item, score=scores[k]) for k, _, item in labels(inventory) if k in scores
    ]
    return sorted(hits, key=lambda h: -h["score"])[:50]

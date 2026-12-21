"""Derived indexes contain opaque keys, scoped term vectors and evidence relationships."""

import hashlib, os, uuid, re, math
from collections import Counter
from functools import lru_cache
import httpx
from neo4j import GraphDatabase
from .evidence import embed, ollama
from .scope import workspace
from . import cache
from .resources import batch_size, graph_limit, timeout

config = (
    "v2-"
    + hashlib.sha256(
        repr((embed, os.getenv("MODEL_REVISION", "1"), os.getenv("EMBED_URL"))).encode()
    ).hexdigest()[:16]
)
collection = "evidence_" + config.replace("-", "_")
url = os.getenv("QDRANT_URL", "http://qdrant:6333")


def scope(sid):
    return workspace.get() + ":" + str(sid)


def document(item):
    return " ".join(
        str(
            item.get("scanner_priority", item.get(k, ""))
            if k == "priority"
            else item.get(k, "")
        )
        for k in ("title", "path", "source", "priority", "text", "fix")
    )[:3200]


def sparse(text):
    tokens = Counter(
        int.from_bytes(hashlib.sha256(w.encode()).digest()[:4], "big")
        for w in re.findall(r"[\w.-]+", text.lower())
    )
    return dict(
        indices=sorted(tokens), values=[1 + math.log(tokens[k]) for k in sorted(tokens)]
    )


def dense(texts):
    return cache.encode(texts, config, encode_batch)


def encode_batch(texts):
    service = os.getenv("EMBED_URL")
    if service:
        if service != "http://encoder:80":
            raise ValueError("Only internal encoder supported")
        with httpx.Client(timeout=timeout, trust_env=False) as client:
            result = (
                client.post(
                    service + "/embed", json={"inputs": texts, "truncate": True}
                )
                .raise_for_status()
                .json()
            )
    else:
        result = ollama("embed", model=embed, input=texts)["embeddings"]
    if (
        len(result) != len(texts)
        or not result[0]
        or any(len(x) != len(result[0]) for x in result)
    ):
        raise ValueError("Embedding mismatch")
    return result


def selector(sid):
    return {"must": [{"key": "scope", "match": {"value": scope(sid)}}]}


@lru_cache(maxsize=1)
def graph(pid):
    return GraphDatabase.driver(
        "bolt://neo4j:7687",
        auth=("neo4j", os.environ["GRAPH_PASSWORD"]),
        connection_timeout=5,
        connection_acquisition_timeout=15,
    )


def cypher(statement, **args):
    return (
        graph(os.getpid())
        .execute_query(statement, parameters_=args, database_="neo4j")
        .records
    )


def client():
    return httpx.Client(
        base_url=url,
        headers={"api-key": os.environ["VECTOR_KEY"]},
        timeout=30,
        trust_env=False,
    )


def purge(sid):
    with client() as c:
        for entry in (
            c.get("/collections").raise_for_status().json()["result"]["collections"]
        ):
            if re.fullmatch(
                "(?:evidence|navigation)_v[0-9]+_[a-f0-9]{16}(?:_dense|_terms)?",
                entry["name"],
            ):
                c.post(
                    "/collections/" + entry["name"] + "/points/delete?wait=true",
                    json={"filter": selector(sid)},
                ).raise_for_status()
    cypher("MATCH (n:EvidenceEntity {scope:$scope}) DETACH DELETE n", scope=scope(sid))


def sync(sid, items, progress):
    base = "/collections/" + collection
    with client() as c:
        cypher(
            "CREATE CONSTRAINT evidence_scope IF NOT EXISTS FOR (n:EvidenceEntity) REQUIRE (n.scope,n.uid) IS UNIQUE"
        )
        for start in range(0, len(items), batch_size):
            progress("EVIDENCE", start, len(items))
            batch = items[start : start + batch_size]
            ids = [
                str(uuid.uuid5(uuid.NAMESPACE_URL, scope(sid) + ":" + i["key"]))
                for i in batch
            ]
            existing = set()
            if c.get(base).status_code == 200:
                existing = {
                    x["id"]
                    for x in c.post(
                        base + "/points",
                        json={"ids": ids, "with_payload": False, "with_vector": False},
                    )
                    .raise_for_status()
                    .json()["result"]
                }
            pending = [
                (key, item) for key, item in zip(ids, batch) if key not in existing
            ]
            texts = [document(item) for _, item in pending]
            if texts:
                vectors = dense(texts) if embed else []
                schema = (
                    {"semantic": {"size": len(vectors[0]), "distance": "Cosine"}}
                    if vectors
                    else {}
                )
                if c.get(base).status_code == 404:
                    response = c.put(
                        base,
                        json={
                            "vectors": schema,
                            "sparse_vectors": {"terms": {"modifier": "idf"}},
                        },
                    )
                    if response.status_code != 409:
                        response.raise_for_status()
                points = []
                for j, (key, item) in enumerate(pending):
                    vector = {"terms": sparse(texts[j])}
                    if vectors:
                        vector["semantic"] = vectors[j]
                    points.append(
                        dict(
                            id=key,
                            vector=vector,
                            payload=dict(
                                scope=scope(sid), key=item["key"], kind=item["kind"]
                            ),
                        )
                    )
                c.put(
                    base + "/points?wait=true", json={"points": points}
                ).raise_for_status()
            edges = []
            for item in batch:
                refs = [("file", item["path"])] if item.get("path") else []
                refs.extend(
                    ("reference", tag)
                    for tag in sorted(
                        set(
                            re.findall(
                                r"\b(?:CWE-\d+|CVE-\d{4}-\d{4,})\b",
                                document(item).upper(),
                            )
                        )
                    )[:12]
                )
                for kind, value in refs:
                    edges.append(
                        dict(
                            key=item["key"],
                            ref=kind + ":" + hashlib.sha256(value.encode()).hexdigest(),
                            kind=kind,
                        )
                    )
            cypher(
                """UNWIND $rows AS row
    MERGE (e:EvidenceEntity {scope:$scope,uid:row.key})
    MERGE (r:EvidenceEntity {scope:$scope,uid:row.ref})
    MERGE (e)-[link:MENTIONS]->(r)
    SET link.kind=row.kind, link.provenance='literal imported metadata',link.confidence=1.0""",
                scope=scope(sid),
                rows=edges,
            )

    progress("EVIDENCE", len(items), len(items))


def related(sid, keys):
    return [
        r["key"]
        for r in cypher(
            """UNWIND $keys AS key
 MATCH (e:EvidenceEntity {scope:$scope,uid:key})-[:MENTIONS]->(r:EvidenceEntity {scope:$scope})<-[:MENTIONS]-(n:EvidenceEntity {scope:$scope})
 WHERE NOT n.uid IN $keys
 RETURN n.uid AS key,count(*) AS links ORDER BY links DESC,key LIMIT $maximum""",
            maximum=graph_limit,
            keys=keys,
            scope=scope(sid),
        )
    ]


def ranked(sid, query, semantic, kind, generation):
    key = (scope(sid), generation, config, semantic, kind, cache.fingerprint(query))
    cached = cache.queries.get(key)
    if cached is not None:
        return cached, True
    filters = selector(sid)
    if kind != "all":
        filters["must"].append({"key": "kind", "match": {"value": kind}})
    vector = dense([query])[0] if semantic else sparse(query)
    if not vector or (not semantic and not vector["indices"]):
        return [], False
    with client() as c:
        result = (
            c.post(
                "/collections/" + collection + "/points/query",
                json={
                    "query": vector,
                    "using": "semantic" if semantic else "terms",
                    "filter": filters,
                    "limit": 30,
                    "with_payload": True,
                    "score_threshold": (
                        float(os.getenv("MIN_COSINE", "0.25")) if semantic else 0.0
                    ),
                },
            )
            .raise_for_status()
            .json()
        )
    pairs = [(x["payload"]["key"], x["score"]) for x in result["result"]["points"]]
    cache.queries.put(key, pairs)
    return pairs, False

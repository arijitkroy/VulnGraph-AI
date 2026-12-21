import ast, hashlib, json, re, tomllib
from .archives import archive
from .manifests import supported, declarations
from pathlib import PurePosixPath
from pathspec import GitIgnoreSpec
from .store import database
from packaging.requirements import Requirement, InvalidRequirement

manifests = {
    "package.json",
    "package-lock.json",
    "requirements.txt",
    "Cargo.toml",
    "Cargo.lock",
    "pyproject.toml",
    "uv.lock",
    "poetry.lock",
    "composer.json",
    "composer.lock",
    "go.mod",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def safe(path):
    if (
        not path
        or len(path) > 400
        or path.startswith("/")
        or any(c in path for c in "\\:")
        or ".." in path.split("/")
        or not path.isprintable()
    ):
        raise ValueError()
    return str(PurePosixPath(path))


def clean(value):
    return re.sub(
        r"(?i)(?:password|authorization|token|secret|api[_-]?key)\s*[:=].*|(?:https?|git\+https?)://\S+|[A-Za-z0-9_/+=-]{40,}",
        "[redacted]",
        str(value),
    )[:1500]


def packages(name, s):
    def rows(eco, values, resolved=False):
        for k, v in values.items():
            if isinstance(v, dict):
                v = v.get("version", "unknown")
            yield [eco, clean(k), clean(v), resolved]

    if supported(name):
        for eco, key, value, locked in declarations(name, s):
            yield [eco, clean(key), clean(value), locked]
    elif name.endswith(".json") or name == "composer.lock":
        doc = json.loads(s)
        if name == "package-lock.json":
            for path, item in doc.get("packages", {}).items():
                if "node_modules/" in path and item.get("version"):
                    yield from rows(
                        "npm",
                        {
                            item.get("name")
                            or path.split("node_modules/")[-1]: item["version"]
                        },
                        True,
                    )
        elif name == "composer.lock":
            for item in doc.get("packages", []):
                yield from rows("Packagist", {item["name"]: item["version"]}, True)
        else:
            for key in (
                "dependencies",
                "devDependencies",
                "optionalDependencies",
                "peerDependencies",
                "require",
                "require-dev",
            ):
                yield from rows(
                    "npm" if name == "package.json" else "Packagist", doc.get(key, {})
                )
    elif name == "requirements.txt" or name == "go.mod":
        for line in s.splitlines():
            if name == "go.mod":
                match = re.match(r"^\s*(?:require\s+)?([\w./-]+)\s+(v[\w.+-]+)", line)
            else:
                try:
                    requirement = Requirement(line.split(" #", 1)[0].strip())
                except InvalidRequirement:
                    continue
                if not requirement.url:
                    yield from rows(
                        "PyPI", {requirement.name: str(requirement.specifier) or "*"}
                    )
                continue
            if match:
                yield from rows(
                    "Go" if name == "go.mod" else "PyPI", {match[1]: match[2] or "*"}
                )
    else:
        doc = tomllib.loads(s)
        eco = "Cargo" if name.startswith("Cargo") else "PyPI"
        if name.endswith(".lock"):
            for item in doc.get("package", []):
                if "version" in item:
                    yield from rows(eco, {item["name"]: item["version"]}, True)
        else:
            yield from rows(eco, doc.get("dependencies", {}))
            yield from rows(
                eco, doc.get("tool", {}).get("poetry", {}).get("dependencies", {})
            )
            for req in doc.get("project", {}).get("dependencies", []):
                yield from packages("requirements.txt", req)


def npm_links(text):
    """Only record explicit dependency names from the lockfile packages map."""
    links = []
    entries = json.loads(text).get("packages", {})
    for location, entry in entries.items():
        parent = entry.get("name") or location.split("node_modules/")[-1]
        for relation in (
            "dependencies",
            "devDependencies",
            "optionalDependencies",
            "peerDependencies",
        ):
            for name in entry.get(relation, {}) or {}:
                if len(links) >= 12000:
                    raise OverflowError()
                links.append(
                    [clean(parent) if location else "<root>", relation, clean(name)]
                )
    return links


def inspect_archive(raw, previous, github):
    from .structure import ADAPTERS, SCHEMA, index_file

    files = {}
    deps = []
    warnings = []
    total = 0
    old = previous.get("files", {})
    old_packages = {}
    for entry in previous.get("packages", []):
        old_packages.setdefault(entry[0], []).append(entry)
    reusable = previous.get("schema") == SCHEMA
    changes = {"added": [], "modified": [], "removed": [], "reused": []}
    with archive(raw, github) as entries:
        rules = {}
        paths = {}
        for original, (size, read) in entries.items():
            path = safe(original)
            if path in paths:
                raise ValueError()
            paths[path] = (size, read)
            if PurePosixPath(path).name == ".gitignore" and size < 8192:
                if len(rules) >= 256:
                    raise ValueError("Ignore limit")
                rules[PurePosixPath(path).parent] = GitIgnoreSpec.from_lines(
                    read().decode("utf8", "replace").splitlines()
                )
        for path, (size, read) in paths.items():
            p = PurePosixPath(path)
            if set(p.parts) & {
                ".git",
                "node_modules",
                "dist",
                "build",
                "target",
                ".venv",
                "vendor",
                "__pycache__",
            }:
                continue
            if any(
                base in rules and rules[base].match_file(str(p.relative_to(base)))
                for base in p.parents
            ):
                continue
            ext = p.suffix[1:].lower()
            adapter = ADAPTERS.get(ext)
            lang = adapter.language if adapter else None
            if not lang and p.name not in manifests and not supported(p.name):
                continue
            if size > 512000:
                warnings.append(path)
                continue
            total += size
            if total > 16000000:
                raise ValueError()
            data = read()
            if len(data) != size:
                raise ValueError()
            fingerprint = digest(data)
            prior = old.get(path)
            if prior and prior["hash"] == fingerprint and reusable:
                files[path] = prior
                deps.extend(old_packages.get(path, []))
                if len(deps) > 15000:
                    raise OverflowError()
                changes["reused"].append(path)
                if path in previous["warnings"]:
                    warnings.append(path)
                continue
            try:
                s = data.decode("utf-8-sig")
            except UnicodeError:
                warnings.append(path)
                continue
            if "\0" in s:
                continue
            if prior is None:
                changes["added"].append(path)
            elif prior["hash"] != fingerprint:
                changes["modified"].append(path)
            info = files[path] = dict(
                language=lang or "Manifest",
                lines=len(s.splitlines()),
                hash=fingerprint,
                symbols=[],
                imports=[],
                chunks=[],
            )
            if lang:
                info.update(index_file(path, ext, data))
                if info["parse_error"]:
                    warnings.append(path)
            try:
                if lang == "Python":
                    modules = []
                    for node in ast.walk(ast.parse(s)):
                        if isinstance(node, ast.Import):
                            modules.extend(a.name for a in node.names)
                        elif isinstance(node, ast.ImportFrom):
                            modules.append(node.module or ".")
                    info["imports"] = sorted(set(modules))
                if not lang:
                    if p.name == "package-lock.json":
                        info["relationships"] = npm_links(s)
                    seen = set()
                    for dep in packages(p.name, s):
                        deps.append([path, *dep])
                        if len(deps) > 15000:
                            raise OverflowError()
                        fingerprint = digest(json.dumps(dep).encode())
                        if fingerprint in seen:
                            continue
                        seen.add(fingerprint)
                        key = digest((path + "\0" + fingerprint).encode())
                        info["chunks"].append(
                            dict(
                                id=key,
                                group=key,
                                parent=None,
                                part=0,
                                symbol=dep[1],
                                type="dependency",
                                ecosystem=dep[0],
                                version=dep[2],
                                locked=dep[3],
                                content_hash=fingerprint,
                                start_line=None,
                                end_line=None,
                            )
                        )
            except (
                ValueError,
                SyntaxError,
                TypeError,
                AttributeError,
                KeyError,
                RecursionError,
            ):
                warnings.append(path)
    if not files:
        raise ValueError()
    changes["removed"] = sorted(old.keys() - files.keys())
    return dict(
        files=files,
        packages=deps,
        warnings=sorted(set(warnings)),
        schema=SCHEMA,
        changes=changes,
        baseline=previous.get("snapshot"),
        chunks=sum(len(f["chunks"]) for f in files.values()),
    )


def ingest(sid, raw):
    import sys, subprocess, os

    with database() as db:
        if not db.execute(
            "UPDATE snapshots SET state='PARSING' WHERE id=? AND state='QUEUED'", (sid,)
        ).rowcount:
            return
        current = db.execute(
            "SELECT owner,name,origin FROM snapshots WHERE id=?", (sid,)
        ).fetchone()
        prior = db.execute(
            "SELECT id,inventory FROM snapshots WHERE owner=? AND name=? AND id<? AND state='COMPLETED' AND (origin IS NULL)=(?=0) ORDER BY id DESC LIMIT 1",
            (current["owner"], current["name"], sid, int(bool(current["origin"]))),
        ).fetchone()
    try:
        previous = {}
        if prior:
            previous = json.loads(prior["inventory"])
            previous["snapshot"] = prior["id"]
        metadata = json.dumps(previous).encode("ascii")
        # Keep parser failures outside the API process and strip application credentials.
        worker = subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "backend.parse_worker",
                "github" if current["origin"] else "archive",
            ],
            input=len(metadata).to_bytes(4, "big") + metadata + raw,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={
                k: v
                for k, v in os.environ.items()
                if k.upper()
                in {"SYSTEMROOT", "PATH", "TEMP", "TMP", "DATA_DIR", "CHUNK_BYTES"}
            },
            timeout=45,
            check=True,
        )
        result = worker.stdout.decode("ascii")
        if not result:
            raise ValueError()
        state = "COMPLETED"
    except subprocess.CalledProcessError as failure:
        state = {3: "FAILED: parser unavailable", 4: "FAILED: inventory limit"}.get(
            failure.returncode, "FAILED: invalid archive or parse failure"
        )
        result = None
    except Exception as error:
        state = "FAILED: " + type(error).__name__
        result = None
    with database() as db:
        db.execute(
            "UPDATE snapshots SET state=?, inventory=? WHERE id=? AND state='PARSING'",
            (state, result, sid),
        )

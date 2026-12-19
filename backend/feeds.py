"""Fixed public endpoints only. No inventory, credentials or prompts leave the workspace."""

import os, time, uuid, json, re, zipfile, io, csv
from defusedxml.ElementTree import iterparse
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlsplit
import httpx
from .store import database
from . import catalog

ASVS_PATH = "5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv"
URLS = {
    "asvs": "https://api.github.com/repos/OWASP/ASVS/commits",
    "kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "github": "https://api.github.com/advisories",
    "nvd": "https://services.nvd.nist.gov/rest/json/cves/2.0",
    "osv": "https://api.osv.dev/v1/vulns/",
    "cwe": "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip",
}
WATCH = list(
    dict.fromkeys(
        s.strip() for s in os.getenv("OSV_WATCH_IDS", "").split(",") if s.strip()
    )
)
if len(WATCH) > 25 or any(
    not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{1,150}", v) for v in WATCH
):
    raise ValueError("Invalid OSV watchlist")
INTERVAL = max(2, min(168, int(os.getenv("FEED_INTERVAL_HOURS", "6")))) * 3600
LOOKBACK = max(1, min(365, int(os.getenv("FEED_LOOKBACK_DAYS", "7"))))


class RetryLater(Exception):
    def __init__(self, delay):
        self.delay = min(86400, max(900, delay))


def fetch(client, source, params, etag=None, watch_id="", revision=None):
    if watch_id and (source != "osv" or watch_id not in WATCH):
        raise ValueError("Unexpected advisory")
    url = URLS[source] + watch_id
    if revision is not None:
        if source != "asvs" or not re.fullmatch("[0-9a-f]{40}", revision):
            raise ValueError("Invalid ASVS revision")
        url = f"https://raw.githubusercontent.com/OWASP/ASVS/{revision}/{ASVS_PATH}"
    headers = {"If-None-Match": etag} if etag else {}
    for attempt in range(3):
        try:
            with client.stream("GET", url, params=params, headers=headers) as response:
                if response.status_code == 304 and etag:
                    return None, etag, None
                if (
                    response.status_code in (403, 429)
                    or "retry-after" in response.headers
                ):
                    seconds = response.headers.get("retry-after", "")
                    raise RetryLater(int(seconds) if seconds.isdigit() else 3600)
                response.raise_for_status()
                raw = bytearray()
                for block in response.iter_bytes(65536):
                    raw.extend(block)
                    if len(raw) > 16000000:
                        raise ValueError("Feed page too large")
                return (
                    bytes(raw) if source == "cwe" or revision else json.loads(raw),
                    response.headers.get("etag"),
                    response.links.get("next", {}).get("url"),
                )
        except (httpx.TransportError, httpx.HTTPStatusError) as exc:
            if (
                attempt == 2
                or isinstance(exc, httpx.HTTPStatusError)
                and exc.response.status_code < 500
            ):
                raise
            time.sleep(7 * (attempt + 1))


def cwe_index(raw):
    # Keep a reference directory, without copying weakness descriptions or examples.
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        entries = [x for x in z.infolist() if x.filename.endswith(".xml")]
        if len(entries) != 1 or entries[0].file_size > 65000000:
            raise ValueError("CWE archive bounds")
        with z.open(entries[0]) as stream:
            events = iterparse(stream, events=("start", "end"), forbid_dtd=True)
            _, root = next(events)
            if not root.tag.endswith("Weakness_Catalog"):
                raise ValueError("Invalid catalog root")
            modified = root.attrib["Date"]
            version = root.attrib["Version"]
            for event, node in events:
                if event != "end":
                    continue
                if node.tag.split("}")[-1] == "Weakness":
                    number = str(int(node.attrib["ID"]))
                    key = "CWE-" + number
                    yield catalog.Advisory(
                        identifier=key,
                        title=f"{key} · MITRE CWE reference {version}",
                        modified=modified,
                        cwes=[key],
                        withdrawn=node.get("Status") == "Deprecated",
                        references=[
                            f"https://cwe.mitre.org/data/definitions/{number}.html",
                            "https://cwe.mitre.org/about/termsofuse.html",
                        ],
                    )
                node.clear()


def load(source, feed):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    since = feed["since_date"] or (now - timedelta(days=LOOKBACK)).isoformat()
    start = datetime.fromisoformat(feed["watermark"] or since)
    end = min(now, start + timedelta(days=1))
    start -= timedelta(minutes=5)
    items = []
    with httpx.Client(
        timeout=25,
        trust_env=False,
        follow_redirects=False,
        headers={"User-Agent": "VulnGraph-AI/1.0", "Accept-Encoding": "identity"},
    ) as client:
        if source == "asvs":
            commits, etag, _ = fetch(
                client, source, {"per_page": 1, "path": ASVS_PATH}, feed["etag"]
            )
            if commits is None:
                return None, etag, None, now.isoformat()
            commit = commits[0]
            raw, _, _ = fetch(client, source, {}, revision=commit["sha"])
            for row in csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))):
                identifier = "ASVS-5.0.0-" + row["req_id"].strip()
                items.append(
                    catalog.Advisory(
                        identifier=identifier,
                        title=row["chapter_name"] + " / " + row["section_name"],
                        description=row["req_description"],
                        modified=commit["commit"]["committer"]["date"],
                        references=[
                            f"https://github.com/OWASP/ASVS/blob/{commit['sha']}/{ASVS_PATH}",
                            "https://creativecommons.org/licenses/by-sa/4.0/",
                        ],
                    )
                )
            if not items or len({i.identifier for i in items}) != len(items):
                raise ValueError("Invalid ASVS records")
            return items, etag, None, now.isoformat()
        if source == "osv":
            if not WATCH:
                raise ValueError("OSV watchlist is empty")
            for number, key in enumerate(WATCH):
                if number:
                    time.sleep(1)
                record, _, _ = fetch(client, source, {}, watch_id=key)
                if record["id"] != key:
                    raise ValueError("Unexpected OSV identifier")
                items.append(catalog.osv(record))
            return items, None, None, now.isoformat()
        if source == "cwe":
            data, etag, _ = fetch(client, source, {}, feed["etag"])
            if data is None:
                return None, etag, None, now.isoformat()
            items = list(cwe_index(data))
            if not items:
                raise ValueError("Empty CWE catalog")
            return items, etag, None, now.isoformat()
        if source == "kev":
            data, etag, _ = fetch(client, source, {}, feed["etag"])
            if data is None:
                return None, etag, None, now.isoformat()
            rows = data["vulnerabilities"]
            if not rows or len(rows) != int(data["count"]):
                raise ValueError("Incomplete catalog")
            items = [catalog.kev(row) for row in rows]
            if len({i.identifier for i in items}) != len(items):
                raise ValueError("Duplicate identifier")
            return items, etag, None, now.isoformat()

        def stamp(dt):
            return dt.isoformat(
                timespec="milliseconds" if source == "nvd" else "seconds"
            ).replace("+00:00", "Z")

        if source == "github":
            params = {
                "type": "reviewed",
                "sort": "updated",
                "direction": "asc",
                "per_page": 100,
                "updated": stamp(start) + ".." + stamp(end),
            }
        else:
            params = {
                "lastModStartDate": stamp(start),
                "lastModEndDate": stamp(end),
                "resultsPerPage": 200,
                "startIndex": 0,
            }
        for page in range(30):
            if page:
                time.sleep(7 if source == "nvd" else 1)
            data, _, link = fetch(client, source, params)
            if source == "github":
                if not isinstance(data, list):
                    raise ValueError("Invalid page")
                items.extend(catalog.github(row) for row in data)
                if not link:
                    break
                # Only copy the opaque cursor. Never request a feed-supplied URL.
                params["after"] = parse_qs(urlsplit(link).query)["after"][0]
            else:
                if data["startIndex"] != params["startIndex"]:
                    raise ValueError("Bad offset")
                # Large NVD bulk revisions can exceed the per-run page budget.
                if not page:
                    while data["totalResults"] > 6000 and end - start > timedelta(
                        minutes=15
                    ):
                        end = start + (end - start) / 2
                        params["lastModEndDate"] = stamp(end)
                        time.sleep(7)
                        data, _, _ = fetch(client, source, params)
                        if data["startIndex"] != 0:
                            raise ValueError("Bad first page")
                rows = data["vulnerabilities"]
                items.extend(catalog.nvd(row) for row in rows)
                params["startIndex"] += len(rows)
                if params["startIndex"] >= data["totalResults"]:
                    break
                if not rows:
                    raise ValueError("Incomplete page")
        else:
            raise ValueError("Feed page limit")
    return items, None, since, end.isoformat()


def sync(source, manual=False):
    if source not in URLS:
        raise ValueError("Unknown source")
    now = int(time.time())
    run = uuid.uuid4().hex
    lease = now + 960
    with database() as db:
        feed = db.execute(
            """UPDATE feed SET lease=? WHERE source=? AND lease<=? AND
          ((enabled=1 AND next_run<=?) OR (?=1 AND last_error IS NULL AND (last_success IS NULL OR last_success<=?)) OR (?=1 AND next_run<=?))
          RETURNING *""",
            (lease, source, now, now, int(manual), now - 120, int(manual), now),
        ).fetchone()
        if not feed:
            return False
        db.execute(
            "UPDATE feed_run SET state='INTERRUPTED',finished=? WHERE source=? AND state='RUNNING'",
            (now, source),
        )
        db.execute(
            "INSERT INTO feed_run(id,source,started,state) VALUES(?,?,?,'RUNNING')",
            (run, source, now),
        )
    try:
        items, etag, since, watermark = load(source, feed)
        with database() as db:
            if not db.execute(
                "UPDATE feed SET lease=0 WHERE source=? AND lease=?", (source, lease)
            ).rowcount:
                return False
            changed = 0
            if items is not None:
                for item in items:
                    changed += catalog.save(db, source, item)
                if source in ("kev", "cwe", "osv", "asvs"):
                    current = {i.identifier for i in items}
                    for row in db.execute(
                        "SELECT identifier FROM advisory WHERE source=?", (source,)
                    ).fetchall():
                        if row["identifier"] not in current:
                            db.execute(
                                "DELETE FROM advisory WHERE source=? AND identifier=?",
                                (source, row["identifier"]),
                            )
                            changed += 1
            finished = int(time.time())
            delay = (
                300
                if finished - datetime.fromisoformat(watermark).timestamp() > 900
                else INTERVAL
            )
            db.execute(
                "UPDATE feed SET last_success=?,last_error=NULL,next_run=?,watermark=?,since_date=?,etag=? WHERE source=?",
                (finished, finished + delay, watermark, since, etag, source),
            )
            db.execute(
                "UPDATE feed_run SET finished=?,state='COMPLETED',changed=? WHERE id=?",
                (finished, changed, run),
            )
    except Exception as error:
        finished = int(time.time())
        detail = type(error).__name__
        if isinstance(error, httpx.HTTPStatusError):
            detail += " " + str(error.response.status_code)
        delay = error.delay if isinstance(error, RetryLater) else 1800
        with database() as db:
            db.execute(
                "UPDATE feed SET lease=0,last_error=?,next_run=? WHERE source=? AND lease=?",
                (detail, finished + delay, source, lease),
            )
            db.execute(
                "UPDATE feed_run SET finished=?,state='FAILED',detail=? WHERE id=?",
                (finished, detail, run),
            )
        return False
    return True

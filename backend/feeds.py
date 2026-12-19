"""Fixed public endpoints only. No inventory, credentials or prompts leave the workspace."""

import os, time, uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlsplit
import httpx
from .store import database
from . import catalog

URLS = {
    "kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "github": "https://api.github.com/advisories",
    "nvd": "https://services.nvd.nist.gov/rest/json/cves/2.0",
}
INTERVAL = max(2, min(168, int(os.getenv("FEED_INTERVAL_HOURS", "6")))) * 3600
LOOKBACK = max(1, min(365, int(os.getenv("FEED_LOOKBACK_DAYS", "7"))))


class RetryLater(Exception):
    def __init__(self, delay):
        self.delay = min(86400, max(900, delay))


def fetch(client, source, params, etag=None):
    headers = {"If-None-Match": etag} if etag else {}
    for attempt in range(3):
        try:
            with client.stream(
                "GET", URLS[source], params=params, headers=headers
            ) as response:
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
                import json

                return (
                    json.loads(raw),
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
            return dt.isoformat(timespec="seconds").replace("+00:00", "Z")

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
                if source == "kev":
                    current = {i.identifier for i in items}
                    for row in db.execute(
                        "SELECT identifier FROM advisory WHERE source='kev'"
                    ).fetchall():
                        if row["identifier"] not in current:
                            db.execute(
                                "DELETE FROM advisory WHERE source='kev' AND identifier=?",
                                (row["identifier"],),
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

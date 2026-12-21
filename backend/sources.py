"""Pinned GitHub archives. Never accept an arbitrary transport or follow redirects."""

import asyncio, os, re
from urllib.parse import quote, urlsplit
import httpx
from fastapi import HTTPException
from pydantic import BaseModel, Field, field_validator


class GitSource(BaseModel):
    repository: str = Field(max_length=200)
    ref: str = Field(default="HEAD", max_length=180)

    @field_validator("repository")
    @classmethod
    def slug(cls, value):
        value = (
            value.removeprefix("https://github.com/")
            .removesuffix("/")
            .removesuffix(".git")
        )
        if not re.fullmatch(
            r"[a-zA-Z0-9-]{1,39}/[\w.-]{1,100}", value, re.ASCII
        ) or value.split("/")[1] in {".", ".."}:
            raise ValueError("Expected GitHub owner/repository")
        return value.lower()

    @field_validator("ref")
    @classmethod
    def revision(cls, value):
        if (
            not re.fullmatch(r"[\w][\w./-]*", value, re.ASCII)
            or ".." in value
            or "//" in value
            or value.endswith("/")
        ):
            raise ValueError("Invalid ref")
        return value


async def read(client, url, headers, limit, redirect=False):
    async with client.stream("GET", url, headers=headers) as response:
        if redirect and response.status_code == 302:
            dest = response.headers.get("location", "")
            parsed = urlsplit(dest)
            if (
                parsed.scheme != "https"
                or parsed.netloc != "codeload.github.com"
                or not parsed.path.startswith("/")
            ):
                raise HTTPException(502, "Unexpected archive host")
            return dest
        if response.status_code != 200:
            raise HTTPException(
                422 if response.status_code == 404 else 502,
                "GitHub request failed. Check repository access, revision and quota.",
            )
        result = bytearray()
        async for block in response.aiter_bytes(65536):
            result.extend(block)
            if len(result) > limit:
                raise HTTPException(413, "Repository response exceeds limit")
        return bytes(result)


async def acquire(source, known_commit, use_credentials=False):
    repo = source.repository
    headers = {"Accept": "application/vnd.github+json"}
    if (
        use_credentials
        and repo == os.getenv("GITHUB_REPOSITORY", "").lower()
        and os.getenv("GITHUB_READ_TOKEN")
    ):
        headers["Authorization"] = "Bearer " + os.environ["GITHUB_READ_TOKEN"]
    base = f"https://api.github.com/repos/{repo}"
    try:
        async with asyncio.timeout(60), httpx.AsyncClient(
            timeout=15,
            trust_env=False,
            follow_redirects=False,
            headers={"Accept-Encoding": "identity"},
        ) as client:
            sha = await read(
                client,
                base + "/commits/" + quote(source.ref, safe=""),
                {**headers, "Accept": "application/vnd.github.sha"},
                256,
            )
            commit = sha.strip().decode("ascii")
            if not re.fullmatch("[a-f0-9]{40}", commit):
                raise HTTPException(502, "Invalid commit metadata")
            existing = await asyncio.to_thread(known_commit, repo, commit)
            if existing is not None:
                return commit, None, existing
            location = await read(
                client, base + "/zipball/" + commit, headers, 8000000, True
            )
            if isinstance(location, str):
                # Never forward API authorization headers to the signed URL.
                raw = await read(client, location, {}, 8000000)
            else:
                raw = location
            return commit, raw, None
    except (TimeoutError, httpx.HTTPError, UnicodeError, ValueError):
        raise HTTPException(502, "GitHub archive unavailable") from None

from __future__ import annotations

import json
import os
import tempfile
import urllib.request
from pathlib import Path

USER_AGENT = "ssvc-triage/0.1 (+local SSVC grading)"
TIMEOUT_S = 30.0


def max_bytes() -> int:
    """Largest feed response read (SSVC_FEED_MAX_MB, default 64): feeds and registries are fixed
    hosts, but a broken or hostile response must not exhaust memory."""
    return int(float(os.environ.get("SSVC_FEED_MAX_MB", "64")) * 1024 * 1024)


def get_json(url: str, timeout: float = TIMEOUT_S):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,  # noqa: S310 — fixed https feeds
                                                "Accept": "application/json"})
    cap = max_bytes()
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        body = resp.read(cap + 1)
    if len(body) > cap:
        raise ValueError(f"{url}: response over {cap >> 20} MiB (SSVC_FEED_MAX_MB)")
    return json.loads(body.decode())


def get_text(url: str, cap: int = 2 * 1024 * 1024, timeout: float = TIMEOUT_S) -> str:
    """A small text document (a POM), capped: over `cap` bytes is an error, not a truncation."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})  # noqa: S310 — fixed https hosts
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        body = resp.read(cap + 1)
    if len(body) > cap:
        raise ValueError(f"{url}: response over {cap >> 10} KiB")
    return body.decode("utf-8", "replace")


def read_json(path: Path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def write_json(path: Path, data) -> None:
    """Atomic write, so an interrupted refresh never leaves a torn cache file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name, suffix=".tmp")
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh)
    os.replace(tmp, path)

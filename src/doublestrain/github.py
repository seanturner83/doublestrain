"""GitHub API client: read-only for the upstream watch, repository advisories and the
Dependabot drain's inputs (alerts, pull requests, manifests). The only writes are the drain's
opt-in pull-request actions (`send`, at the end of this file). Everything it returns is
UNTRUSTED DATA written by whoever controls the upstream repo (fresh, unreviewed commits
included): it is fetched as JSON, never cloned, built or executed.

Rules (as pkgsrc): https://api.github.com only; owner/repo/ref/sha validated and each
path segment escaped, so nothing publisher-supplied shapes the URL beyond a validated
segment; redirects followed only within api.github.com (renamed repos); byte caps;
nested-JSON guard; per-file patch text capped. Responses are cached with their ETag, so
an unchanged resource costs a 304 (no rate limit) on the next watch run; commit objects
are immutable by sha and cached for good.

Token: SSVC_GITHUB_TOKEN or GITHUB_TOKEN, else the file SSVC_GITHUB_TOKEN_FILE (default
~/.keys/github.token, then ~/.keys/github.key). Public read only is enough (a fine-grained token with no
permissions). It is sent only to api.github.com and never logged.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

logger = logging.getLogger(__name__)

HOST = "api.github.com"
API = f"https://{HOST}"
MAX_JSON = 24 << 20
MAX_PATCH = 64 << 10          # per file, kept for ranking / triage
MAX_MESSAGE = 8000
MAX_FILES = 300

OWNER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})")
REPO = re.compile(r"[A-Za-z0-9._-]{1,100}")
SHA = re.compile(r"[0-9a-f]{7,40}")
REF = re.compile(r"[A-Za-z0-9@_+][A-Za-z0-9@._/+-]{0,199}")


class GitHubError(Exception):
    pass


class RateLimited(GitHubError):
    def __init__(self, reset: float):
        super().__init__(f"GitHub rate limit; resets at {time.strftime('%H:%M:%S', time.localtime(reset))}")
        self.reset = reset


def _check(owner: str, repo: str, ref: str | None = None) -> None:
    if not (isinstance(owner, str) and OWNER.fullmatch(owner)):
        raise GitHubError(f"invalid owner {owner!r}")
    if not (isinstance(repo, str) and REPO.fullmatch(repo)) or set(repo) <= {"."}:
        raise GitHubError(f"invalid repo {repo!r}")
    if ref is not None and not (isinstance(ref, str) and REF.fullmatch(ref)
                                and ".." not in ref and "//" not in ref and not ref.endswith(("/", ".lock"))):
        raise GitHubError(f"invalid ref {ref!r}")


def token() -> str:
    t = os.environ.get("SSVC_GITHUB_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    files = ([os.environ["SSVC_GITHUB_TOKEN_FILE"]] if os.environ.get("SSVC_GITHUB_TOKEN_FILE")
             else ["~/.keys/github.token", "~/.keys/github.key"])
    for f in files if not t else ():
        try:
            t = Path(f).expanduser().read_text()
            break
        except OSError:
            t = ""
    t = t.strip()
    # App installation tokens are long (hundreds of characters) and carry "." and "-"; nothing here
    # can break out of the Authorization header
    if re.fullmatch(r"[A-Za-z0-9_.-]{20,1024}", t):
        return t
    global _TOKEN_WARNED
    if t and not _TOKEN_WARNED:
        _TOKEN_WARNED = True
        print(f"GitHub token ignored: {len(t)} characters, not the expected shape "
              "(20-1024 of letters, digits, _ . -); check for quotes, spaces or a wrapped line", file=sys.stderr)
    return ""


_TOKEN_WARNED = False


def cache_root() -> Path:
    return Path(os.environ.get("SSVC_GITHUB_CACHE", "~/.cache/ssvc-triage/github")).expanduser()


class _SameHost(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u = urllib.parse.urlparse(newurl)
        if u.scheme != "https" or u.hostname != HOST:
            raise GitHubError(f"refusing redirect off {HOST}: {newurl[:200]}")
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and token():
            new.add_unredirected_header("Authorization", f"Bearer {token()}")
        return new


def _http(url: str, etag: str | None) -> tuple[int, bytes, dict]:
    """GET -> (status, body, headers). Patched in tests."""
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
               "User-Agent": "ssvc-triage-watch"}
    if etag:
        headers["If-None-Match"] = etag
    req = urllib.request.Request(url, headers=headers)
    if token():
        req.add_unredirected_header("Authorization", f"Bearer {token()}")
    opener = urllib.request.build_opener(_SameHost)
    try:
        with opener.open(req, timeout=60) as resp:  # noqa: S310 — https://api.github.com only
            body = resp.read(MAX_JSON + 1)
            return resp.status, body, dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(4096) if exc.fp else b"", dict(exc.headers or {})
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise GitHubError(f"GET {url}: {exc}") from exc


def _cache_path(url: str) -> Path:
    return cache_root() / f"{hashlib.sha256(url.encode()).hexdigest()}.json"


def _read_cache(url: str) -> dict | None:
    try:
        d = json.loads(_cache_path(url).read_text())
        return d if isinstance(d, dict) and d.get("url") == url else None
    except (OSError, ValueError, RecursionError):
        return None


def _write_cache(url: str, data, etag: str | None, immutable: bool, next_url: str | None = None) -> None:
    p = _cache_path(url)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=p.parent, suffix=".tmp")
    with os.fdopen(fd, "w") as fh:
        json.dump({"url": url, "etag": etag, "immutable": immutable, "at": time.time(), "data": data,
                   "next": next_url}, fh)
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)


def get(segments: list[str], params: dict | None = None, *, immutable: bool = False, offline: bool = False):
    """GET /<escaped segments>?params -> parsed JSON (None on 404). Raises GitHubError."""
    path = "/".join(urllib.parse.quote(s, safe="") for s in segments)
    q = "?" + urllib.parse.urlencode(sorted((params or {}).items())) if params else ""
    return _get_url(f"{API}/{path}{q}", immutable=immutable, offline=offline)[0]


_NEXT = re.compile(r'<([^>]{1,2000})>\s*;\s*rel="next"')


def get_all(segments: list[str], params: dict | None = None, *, max_pages: int = 10,
            offline: bool = False, strict: bool = False) -> list:
    """Every page of a list endpoint, following the Link rel="next" cursor (endpoints such as
    repository security advisories paginate by cursor and ignore page=). The next URL must stay
    on the API host; at most max_pages pages. `strict`: a list that isn't there (404: no such
    repo, or one this token can't see) or runs past max_pages raises instead of reading as
    empty or complete."""
    path = "/".join(urllib.parse.quote(s, safe="") for s in segments)
    q = "?" + urllib.parse.urlencode(sorted((params or {}).items())) if params else ""
    url, out = f"{API}/{path}{q}", []
    for page in range(max_pages):
        data, nxt = _get_url(url, offline=offline)
        if not isinstance(data, list):
            if strict and not page and not offline:
                raise GitHubError(f"GET /{path}: not found, or not visible to this token")
            break
        out += data
        if not nxt or not nxt.startswith(API + "/"):
            break
        url = nxt
    else:
        if strict:
            raise GitHubError(f"GET /{path}: more than {max_pages} pages")
    return out


def _get_url(url: str, *, immutable: bool = False, offline: bool = False):
    """-> (parsed JSON or None on 404, the Link rel="next" URL or None)."""
    cached = _read_cache(url)
    if cached and (cached.get("immutable") or offline):
        return cached["data"], cached.get("next")
    if offline:
        return None, None
    for attempt in range(4):                       # transient: dropped connection, 5xx, abuse limit
        try:
            status, body, headers = _http(url, cached.get("etag") if cached else None)
        except GitHubError:
            if attempt == 3:
                raise
            time.sleep(2 ** attempt)
            continue
        retry_after = headers.get("Retry-After")
        if status in (500, 502, 503, 504) or (status == 403 and retry_after):
            if attempt == 3:
                break
            time.sleep(min(60.0, float(retry_after) if retry_after and retry_after.isdigit() else 2 ** attempt))
            continue
        break
    if status == 304 and cached:
        return cached["data"], cached.get("next")
    if status == 404:
        return None, None
    if status in (403, 429) and (headers.get("X-RateLimit-Remaining") == "0" or status == 429):
        raise RateLimited(float(headers.get("X-RateLimit-Reset") or time.time() + 3600))
    if status != 200:
        raise GitHubError(f"GET {url}: HTTP {status}")
    if len(body) > MAX_JSON:
        raise GitHubError(f"GET {url}: response over {MAX_JSON >> 20} MiB")
    try:
        data = json.loads(body)
    except (ValueError, RecursionError) as exc:
        raise GitHubError(f"GET {url}: bad JSON") from exc
    m = _NEXT.search(headers.get("Link") or headers.get("link") or "")
    nxt = m.group(1) if m else None
    _write_cache(url, data, headers.get("ETag"), immutable, nxt)
    return data, nxt


# --- endpoints (trimmed to what the watch uses) ------------------------------------
def _s(v, n: int) -> str:
    return v[:n] if isinstance(v, str) else ""


def repo(owner: str, name: str, *, offline: bool = False) -> dict | None:
    _check(owner, name)
    d = get(["repos", owner, name], offline=offline)
    if not isinstance(d, dict):
        return None
    full = _s(d.get("full_name"), 200)
    return {"full_name": full, "archived": bool(d.get("archived")), "fork": bool(d.get("fork")),
            "default_branch": _s(d.get("default_branch"), 200), "pushed_at": _s(d.get("pushed_at"), 40)}


def _commit_summary(c: dict) -> dict:
    inner = c.get("commit") if isinstance(c.get("commit"), dict) else {}
    author = inner.get("author") if isinstance(inner.get("author"), dict) else {}
    sha = _s(c.get("sha"), 40)
    return {"sha": sha if SHA.fullmatch(sha) else "", "message": _s(inner.get("message"), MAX_MESSAGE),
            "date": _s(author.get("date"), 40),
            "parents": [_s(p.get("sha"), 40) for p in c.get("parents") or [] if isinstance(p, dict)]}


def compare(owner: str, name: str, base: str, head: str, *, max_commits: int = 500,
            offline: bool = False) -> dict | None:
    """Commits on head not on base (oldest first), up to max_commits. {"status",
    "ahead_by", "commits", "truncated"} or None (unknown ref)."""
    _check(owner, name, base)
    _check(owner, name, head)
    out, page = None, 1
    while True:
        d = get(["repos", owner, name, "compare", f"{base}...{head}"], {"per_page": 100, "page": page},
                offline=offline)
        if not isinstance(d, dict):
            return out
        commits = [_commit_summary(c) for c in d.get("commits") or [] if isinstance(c, dict)]
        if out is None:
            out = {"status": _s(d.get("status"), 20), "ahead_by": int(d.get("ahead_by") or 0)
                   if isinstance(d.get("ahead_by"), int) else 0, "commits": [], "truncated": False}
        out["commits"] += [c for c in commits if c["sha"]]
        if len(commits) < 100 or len(out["commits"]) >= min(max_commits, out["ahead_by"] or 0):
            break
        page += 1
    out["truncated"] = len(out["commits"]) < out["ahead_by"]
    out["commits"] = out["commits"][:max_commits]
    return out


def commit(owner: str, name: str, ref: str, *, offline: bool = False) -> dict | None:
    """One commit with its files and (capped) patches. Immutable when ref is a full sha."""
    _check(owner, name, ref)
    d = get(["repos", owner, name, "commits", ref], immutable=bool(re.fullmatch(r"[0-9a-f]{40}", ref)),
            offline=offline)
    if not isinstance(d, dict):
        return None
    c = _commit_summary(d)
    files = []
    for f in (d.get("files") or [])[:MAX_FILES]:
        if not isinstance(f, dict):
            continue
        patch = _s(f.get("patch"), MAX_PATCH + 1)
        files.append({"filename": _s(f.get("filename"), 400), "status": _s(f.get("status"), 20),
                      "additions": f.get("additions") if isinstance(f.get("additions"), int) else 0,
                      "deletions": f.get("deletions") if isinstance(f.get("deletions"), int) else 0,
                      "patch": patch[:MAX_PATCH], "patch_truncated": len(patch) > MAX_PATCH or
                      (not patch and (f.get("changes") or 0) > 0)})
    c["files"] = files
    c["files_truncated"] = len(d.get("files") or []) > MAX_FILES
    return c


# --- text that came from upstream, for display --------------------------------------
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f​-‏‪-‮⁦-⁩﻿]")


def safe_text(s: str, n: int = 400) -> str:
    """Strip control/ANSI/bidi characters before anything prints or renders upstream text."""
    return _CTRL.sub("", re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", s or ""))[:n]


# --- the Dependabot drain (drain.py) ------------------------------------------------
_SEG = re.compile(r"[A-Za-z0-9@_+.][A-Za-z0-9@._+ -]{0,199}")
MAX_FILE_BYTES = 16 << 20


def split_path(path: str) -> list[str]:
    """A repository file path as validated segments (no `..`, nothing absolute)."""
    segs = [x for x in (path or "").split("/") if x not in ("", ".")]
    if not segs or (path or "").startswith("/") or any(x == ".." or not _SEG.fullmatch(x) for x in segs):
        raise GitHubError(f"invalid path {path!r}")
    return segs


def dependabot_alerts(*, org: str | None = None, owner: str | None = None, name: str | None = None,
                      offline: bool = False) -> list[dict]:
    """Open Dependabot alerts of an organisation or one repository, as GitHub returns them.
    Readable with a read-only security token (the security manager role; a fine-grained token
    with "Dependabot alerts: read"). Raises GitHubError when the list isn't visible."""
    if org is not None:
        if not OWNER.fullmatch(org):
            raise GitHubError(f"invalid organisation {org!r}")
        seg = ["orgs", org, "dependabot", "alerts"]
    else:
        _check(owner, name)
        seg = ["repos", owner, name, "dependabot", "alerts"]
    return [a for a in get_all(seg, {"state": "open", "per_page": 100}, max_pages=1000, offline=offline, strict=True)
            if isinstance(a, dict)]


def pulls(owner: str, name: str, *, offline: bool = False) -> list[dict]:
    """Open pull requests, trimmed. Titles and bodies are untrusted text."""
    _check(owner, name)
    out = []
    for p in get_all(["repos", owner, name, "pulls"], {"state": "open", "per_page": 100}, max_pages=50, offline=offline):
        if not isinstance(p, dict) or not isinstance(p.get("number"), int):
            continue
        user = p.get("user") if isinstance(p.get("user"), dict) else {}
        head = p.get("head") if isinstance(p.get("head"), dict) else {}
        out.append({"number": p["number"], "author": _s(user.get("login"), 100), "title": _s(p.get("title"), 500),
                    "body": _s(p.get("body"), 60000), "branch": _s(head.get("ref"), 400),
                    "url": _s(p.get("html_url"), 400), "created_at": _s(p.get("created_at"), 40),
                    "labels": [_s(x.get("name"), 100) for x in p.get("labels") or [] if isinstance(x, dict)]})
    return out


def can_push(owner: str, name: str, *, offline: bool = False) -> bool:
    """Does this token have push permission on the repo? Unknown counts as no."""
    _check(owner, name)
    d = get(["repos", owner, name], offline=offline)
    perms = d.get("permissions") if isinstance(d, dict) else None
    return bool(isinstance(perms, dict) and perms.get("push") is True)


def file(owner: str, name: str, path: str, *, offline: bool = False) -> bytes | None:
    """One file from the default branch (a manifest or lockfile), or None. Read as data."""
    import base64
    _check(owner, name)
    d = get(["repos", owner, name, "contents", *split_path(path)], offline=offline)
    if not isinstance(d, dict) or d.get("type") != "file":
        return None
    if isinstance(d.get("size"), int) and d["size"] > MAX_FILE_BYTES:
        raise GitHubError(f"{path}: {d['size'] >> 20} MiB is over the {MAX_FILE_BYTES >> 20} MiB cap")
    if not d.get("content") and d.get("size") and SHA.fullmatch(_s(d.get("sha"), 40)):
        d = get(["repos", owner, name, "git", "blobs", d["sha"]], immutable=True, offline=offline)   # over 1 MB
        if not isinstance(d, dict):
            return None
    if d.get("encoding") != "base64" or not isinstance(d.get("content"), str):
        return None
    try:
        return base64.b64decode(d["content"])
    except ValueError:
        return None


def _http_send(method: str, url: str, payload: dict | None) -> tuple[int, bytes]:
    """One write -> (status, body). Patched in tests."""
    req = urllib.request.Request(url, data=json.dumps(payload).encode() if payload is not None else None, method=method,
                                 headers={"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
                                          "User-Agent": "ssvc-triage-drain", "Content-Type": "application/json"})
    req.add_unredirected_header("Authorization", f"Bearer {token()}")
    try:
        with urllib.request.build_opener(_SameHost).open(req, timeout=60) as resp:  # noqa: S310 — https://api.github.com only
            return resp.status, resp.read(MAX_JSON + 1)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(4096) if exc.fp else b""
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise GitHubError(f"{method} {url}: {exc}") from exc


def send(method: str, segments: list[str], payload: dict | None = None):
    """A write (POST / PATCH / DELETE) to /<escaped segments>. Only `drain --apply` calls
    this. Never cached or retried; needs a token; raises GitHubError unless 2xx."""
    if method not in ("POST", "PATCH", "DELETE"):
        raise GitHubError(f"refusing {method}")
    if not token():
        raise GitHubError("a write needs a GitHub token (SSVC_GITHUB_TOKEN)")
    url = f"{API}/" + "/".join(urllib.parse.quote(s, safe="") for s in segments)
    status, body = _http_send(method, url, payload)
    if not 200 <= status < 300:
        raise GitHubError(f"{method} {url}: HTTP {status}")
    try:
        return json.loads(body) if body else None
    except (ValueError, RecursionError):
        return None

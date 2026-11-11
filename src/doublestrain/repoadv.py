"""Repository security advisories: the vendor's own advisories, before OSV has them.

A project that handles a vulnerability through GitHub publishes a *repository* security
advisory (github.com/<owner>/<repo>/security/advisories/GHSA-...) when it ships the fix.
The *global* GitHub Advisory Database only lists it after GitHub reviews it, and OSV
imports from the global database, so a scanner reading OSV is blind in between. Measured
on Next.js: the 2026-10-14 security release (16.4.1, two critical unauthenticated RCEs)
had its repository advisories published four minutes after the release and reached the
global database on 2026-10-22, eight days later; the 2026-11-03 release (16.4.5 / 15.5.29,
seven advisories with CVEs and ranges) was still absent from both six days on.

`advisories(deps, known=...)` closes that gap: for each dependency it finds the source
repository (from the registry's metadata for that version), lists the repository's
published security advisories, and returns an `osv.Advisory` for every one whose
`vulnerable_version_range` covers the locked version and whose GHSA/CVE id OSV did not
already return for it (`known`). Each carries `origin="repo-advisory"`. The text, ranges,
CVE and severity are the vendor's own; only the timing differs from an OSV row.

What leaves the machine: package names and versions to the registries (as for OSV), and
repository names to api.github.com (`github.py`: validated, ETag-cached, read-only).
Needs a GitHub token (`github.token()`); without one the feed is skipped with a warning,
since the unauthenticated limit (60/h) cannot cover a lockfile. SSVC_REPO_ADVISORIES=0
turns it off. Registry -> repository lookups are cached for 30 days, advisory lists for
SSVC_REPOADV_MAX_AGE_H (default 6h; an unchanged list then costs a 304).

Ecosystems: npm, PyPI, RubyGems, crates.io, Packagist, Go (module paths under github.com)
and Maven (the POM's `scm`, following `<parent>` POMs, which is where most projects declare
it). Only GitHub-hosted projects publish repository advisories.
"""
from __future__ import annotations

import logging
import os
import re
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from . import github
from .advisory_notes import in_range
from .feeds import cache_dir
from .feeds._http import get_json, read_json, write_json
from .osv import Advisory, Dep

logger = logging.getLogger(__name__)

ORIGIN = "repo-advisory"
# OSV ecosystem -> the GitHub advisory ecosystem name
_GH_ECO = {"npm": "npm", "PyPI": "pip", "RubyGems": "rubygems", "crates.io": "rust",
           "Packagist": "composer", "Go": "go", "Maven": "maven"}
_SEV = {"low": "LOW", "medium": "MODERATE", "moderate": "MODERATE", "high": "HIGH", "critical": "CRITICAL"}
_GH_URL = re.compile(r"github\.com[/:]([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100}?)(?:\.git)?(?:[/#?].*)?$", re.I)
_REPO_TTL = 30 * 86400
_WORKERS = 8


def enabled() -> bool:
    return os.environ.get("SSVC_REPO_ADVISORIES", "1") not in ("0", "false", "no", "")


def parse_github(url: str) -> tuple[str, str] | None:
    """owner/repo from the URL forms registries carry: git+https://github.com/o/r.git,
    git://github.com/o/r, git@github.com:o/r.git, https://github.com/o/r/tree/main/pkg,
    github:o/r."""
    if not isinstance(url, str) or not url:
        return None
    u = url.strip()
    if u.startswith("github:"):
        u = "github.com/" + u[len("github:"):]
    m = _GH_URL.search(u)
    if not m:
        return None
    owner, repo = m.group(1), m.group(2)
    return (owner, repo) if repo not in {".", ".."} else None


def _npm_repo(name: str, version: str) -> str | tuple[str, str]:
    """The repository URL, with the package's directory in a monorepo when npm records it
    (`repository.directory`, e.g. packages/client): (url, directory)."""
    d = get_json(f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}/{urllib.parse.quote(version)}")
    r = d.get("repository")
    url = (r.get("url") if isinstance(r, dict) else r) or (d.get("bugs") or {}).get("url") or d.get("homepage") or ""
    directory = r.get("directory") if isinstance(r, dict) and isinstance(r.get("directory"), str) else ""
    return (url, directory) if directory else url


def _pypi_repo(name: str, version: str) -> str:
    info = get_json(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/{urllib.parse.quote(version)}/json").get("info") or {}
    urls = info.get("project_urls") or {}
    for key in ("Source", "Source Code", "Repository", "Code", "GitHub", "Homepage", "Home"):
        if parse_github(urls.get(key, "")):
            return urls[key]
    return next((u for u in urls.values() if parse_github(u)), "") or info.get("home_page") or ""


def _gem_repo(name: str, version: str) -> str:
    d = get_json(f"https://rubygems.org/api/v2/rubygems/{urllib.parse.quote(name)}/versions/{urllib.parse.quote(version)}.json")
    meta = d.get("metadata") or {}
    return (meta.get("source_code_uri") or d.get("source_code_uri") or meta.get("homepage_uri")
            or d.get("homepage_uri") or "")


def _crate_repo(name: str, version: str) -> str:
    return (get_json(f"https://crates.io/api/v1/crates/{urllib.parse.quote(name)}").get("crate") or {}).get("repository") or ""


def _composer_repo(name: str, version: str) -> str:
    d = get_json(f"https://repo.packagist.org/p2/{urllib.parse.quote(name, safe='/')}.json")
    for v in (d.get("packages") or {}).get(name) or []:
        if (v.get("source") or {}).get("url"):
            return v["source"]["url"]
    return ""


def _go_repo(name: str, version: str) -> str:
    return f"https://{name}" if name.startswith("github.com/") else ""


_POM_BLOCK = 64 * 1024
_MAX_PARENTS = 4


def _pom_text(group: str, artifact: str, version: str) -> str:
    from .feeds._http import get_text
    from .pkgsrc import _check_mvn, maven_repo
    _check_mvn(group, artifact, version)
    return get_text(f"{maven_repo()}/{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}.pom")


def _tag(xml: str, name: str) -> str:
    m = re.search(rf"<{name}>\s*([^<]{{1,500}}?)\s*</{name}>", xml)
    return m.group(1) if m else ""


def _maven_repo(name: str, version: str) -> str:
    """The GitHub URL from the POM's <scm> (url, connection, developerConnection), else the
    artifact's own project <url>, walking up <parent> POMs only while a POM declares no <scm> and
    the parent is in the same group (first two groupId segments): an org-wide parent's scm is the
    parent project's repository, not this artifact's (org.apache:apache -> apache/maven-apache-parent).
    The POM is untrusted text: comments stripped, a bounded regex over the scm/parent blocks only
    (no XML parser, no entities), values with an unresolved ${property} skipped, and parse_github
    still validates whatever comes out."""
    group, _, artifact = name.partition(":")
    family = group.split(".")[:2]
    for level in range(_MAX_PARENTS):
        pom = re.sub(r"<!--.*?-->", "", _pom_text(group, artifact, version), flags=re.S)
        scm = re.search(r"<scm>(.{0,%d}?)</scm>" % _POM_BLOCK, pom, re.S)
        cands = [_tag(scm.group(1), t) for t in ("url", "connection", "developerConnection")] if scm else []
        if level == 0:
            # the project's own <url>, outside <parent>, <scm>, <developers>, <organization>...
            top = re.sub(r"<(parent|scm|developers|contributors|organization|licenses|issueManagement|"
                         r"ciManagement|distributionManagement|mailingLists|build|profiles|dependencies|"
                         r"dependencyManagement|repositories|pluginRepositories|reporting)>.*?</\1>", "", pom, flags=re.S)
            cands.append(_tag(top, "url"))
        for c in cands:
            c = c.removeprefix("scm:git:").removeprefix("scm:")
            if c and "${" not in c and parse_github(c):
                return c
        parent = re.search(r"<parent>(.{0,%d}?)</parent>" % _POM_BLOCK, pom, re.S)
        if scm or not parent:
            return ""
        group, artifact, version = (_tag(parent.group(1), t) for t in ("groupId", "artifactId", "version"))
        if not (group and artifact and version) or "${" in group + artifact + version \
                or group.split(".")[:2] != family:
            return ""
    return ""


_RESOLVERS = {"npm": _npm_repo, "PyPI": _pypi_repo, "RubyGems": _gem_repo, "crates.io": _crate_repo,
              "Packagist": _composer_repo, "Go": _go_repo, "Maven": _maven_repo}


def repo_for(dep: Dep, cache: dict, *, offline: bool = False) -> tuple[str, str] | None:
    """The dependency's GitHub repository, or None. Cached (hits and misses) for 30 days."""
    key = f"{dep.ecosystem}|{dep.name}|{dep.version}"
    hit = cache.get(key)
    # entries from before the monorepo directory was recorded are refetched once
    if hit is not None and "dir" in hit and (offline or time.time() - hit.get("at", 0) < _REPO_TTL):
        return tuple(hit["repo"]) if hit.get("repo") else None
    fn = _RESOLVERS.get(dep.ecosystem)
    if offline or fn is None:
        return None
    try:
        got = fn(dep.name, dep.version)
    except Exception as exc:  # noqa: BLE001 — a registry hiccup is a miss for this dep, not a failed scan
        logger.debug("repoadv: no repository for %s (%s)", key, exc)
        return None
    url, directory = got if isinstance(got, tuple) else (got, "")
    gh = parse_github(url)
    directory = directory.strip().strip("/") if gh and re.fullmatch(r"[A-Za-z0-9._@/-]{1,200}", directory or "") \
        and ".." not in directory else ""
    cache[key] = {"repo": list(gh) if gh else None, "dir": directory, "at": time.time()}
    return gh


def package_dir(dep: Dep, cache: dict) -> str:
    """The dependency's directory inside its (monorepo) repository, when the registry records
    one; "" when it doesn't (the package is the whole repository, or nobody said)."""
    return (cache.get(f"{dep.ecosystem}|{dep.name}|{dep.version}") or {}).get("dir") or ""


def list_advisories(owner: str, repo: str, *, offline: bool = False) -> list[dict]:
    """The repository's published security advisories (all pages)."""
    try:
        github._check(owner, repo)          # parse_github already constrains these; checked here too
    except github.GitHubError:
        return []
    # cursor-paginated (Link rel="next"); page= is ignored, so a page loop re-reads page one
    data = github.get_all(["repos", owner, repo, "security-advisories"],
                          {"state": "published", "per_page": 100}, offline=offline)
    seen, out = set(), []
    for a in data:
        if isinstance(a, dict) and a.get("ghsa_id") not in seen:
            seen.add(a.get("ghsa_id"))
            out.append(a)
    return out


_CMP = re.compile(r"(<=|>=|==|=|<|>|\u2264|\u2265)\s*v?([0-9][0-9A-Za-z.+*?-]*)")
_PLACEHOLDER = re.compile(r"[?*]|\.x\b|\.$")


def _parse_range(rng: str) -> list[list[tuple[str, str | None]]] | None:
    """A maintainer-written range (repository advisories are unreviewed: `>= 1.0, < 2.0`,
    `>= 10.0.0  <= 15.5.27`, `>15.0.4 and <15.2.0`, `< 1.2 || >= 2.0, < 2.3`) -> alternatives of
    (op, version) comparators. A placeholder bound (`16.3.?`, `2.x`) is kept as None, unknown;
    text that is not comparators at all makes the whole range unreadable (None)."""
    alts = []
    for alt in re.split(r"\|\||\bor\b", rng):
        alt = alt.strip()
        if not alt:
            continue
        found = _CMP.findall(alt)
        if not found or re.sub(r"[\s,]|\band\b", "", _CMP.sub("", alt)):
            return None
        alts.append([({"\u2264": "<=", "\u2265": ">=", "==": "="}.get(op, op),
                      _placeholder(v) if _PLACEHOLDER.search(v) else v) for op, v in found])
    return alts or None


def _placeholder(v: str) -> tuple[str, str] | None:
    """`16.3.?` / `16.3.x` / `16.3.` -> ("16.3.0", "16.4.0"): the bound is somewhere in that
    interval. None when nothing numeric is left to anchor it."""
    nums = re.findall(r"[0-9]+", re.split(r"[?*x]|\.$", v, maxsplit=1)[0])
    if not nums:
        return None
    lo = ".".join(nums + ["0"])
    hi = ".".join(nums[:-1] + [str(int(nums[-1]) + 1), "0"])
    return lo, hi


def _cmp(version: str, op: str, bound) -> bool:
    """A comparator; a placeholder bound (lo, hi) decides outside its interval and, inside it
    or when unanchored (None), cannot exclude the version (True: missing a real advisory is the
    costly error; the row is flagged unread)."""
    if bound is None:
        return True
    if isinstance(bound, tuple):
        lo, hi = bound
        if op in ("<", "<="):
            return not in_range(version, f">={hi}")      # at/after the interval: definitely not below it
        if op in (">", ">="):
            return not in_range(version, f"<{lo}")       # before the interval: definitely not above it
        return in_range(version, f">={lo},<{hi}")
    return in_range(version, f"{op}{bound}")


def _patched_list(text: str) -> list[str]:
    """Patched versions as listed (`16.4.5`, `15.5.29, 16.4.5`, `v2.1.0`); a placeholder like
    `16.3.?` or `2.x` is not a version and is dropped, never truncated to `16.3`."""
    out = []
    for tok in re.split(r"[,\s]+", text or ""):
        tok = tok.strip().lstrip("v=")
        if re.fullmatch(r"[0-9]+(?:\.[0-9A-Za-z-]+)+", tok) and not _PLACEHOLDER.search(tok) and not tok.endswith(".x"):
            out.append(tok)
    return out


def _matches(adv: dict, dep: Dep) -> tuple[bool, list[str], bool]:
    """Does this advisory cover dep's locked version? -> (covers, patched versions, range_read).
    An entry whose range can't be read counts as covering (missing a real advisory is the
    costly error) and is reported unread; a version at or above every patched version the
    advisory lists, on any line, counts as fixed (fixes are carried forward)."""
    eco = _GH_ECO.get(dep.ecosystem)
    norm = (lambda s: re.sub(r"[-_.]+", "-", s).lower()) if dep.ecosystem == "PyPI" else str.lower
    entries = [v for v in adv.get("vulnerabilities") or []
               if (v.get("package") or {}).get("ecosystem") == eco
               and norm((v.get("package") or {}).get("name") or "") == norm(dep.name)]
    every_patched = sorted({p for v in entries for p in _patched_list(v.get("patched_versions") or "")})
    if every_patched and all(_cmp(dep.version, ">=", p) for p in every_patched):
        return False, every_patched, True
    covers, patched, read = False, [], True
    for v in entries:
        alts = _parse_range((v.get("vulnerable_version_range") or "").strip())
        if alts is None:
            hit, read = True, False
        else:
            hit = any(all(_cmp(dep.version, op, b) for op, b in alt) for alt in alts)
            if hit and any(b is None or isinstance(b, tuple) for alt in alts for _op, b in alt):
                read = False
        if hit:
            covers = True
            patched += _patched_list(v.get("patched_versions") or "")
    return covers, sorted(set(patched)), read


def _advisory(adv: dict, dep: Dep, patched: list[str]) -> Advisory:
    ids = [i for i in (adv.get("cve_id"), adv.get("ghsa_id")) if i]
    return Advisory(ids=sorted(ids, key=lambda x: (not x.startswith("CVE-"), x)),
                    package=dep.name, version=dep.version, ecosystem=dep.ecosystem,
                    summary=github.safe_text(adv.get("summary") or "", 300),
                    details=github.safe_text(adv.get("description") or "", 4000),
                    fixed=patched, severity=_SEV.get((adv.get("severity") or "").lower(), ""),
                    cwes=sorted({c.get("cwe_id") for c in adv.get("cwes") or [] if c.get("cwe_id")}),
                    origin=ORIGIN)


_REVIEWED_MISS_TTL = 6 * 3600     # re-ask OSV for a not-yet-reviewed id after this long


def reviewed(ghsa: str | None, *, offline: bool = False) -> bool:
    """Does a reviewed record exist (OSV, which imports the global GitHub Advisory Database)?
    Hits are cached with the OSV record; misses for 6h, so a newly reviewed advisory takes over
    from the repository copy within hours of OSV listing it."""
    if not ghsa or not re.fullmatch(r"GHSA(-[23456789cfghjmpqrvwx]{4}){3}", ghsa):
        return False
    hit = read_json(cache_dir() / "osv" / f"{ghsa}.json")
    if hit:
        return True
    mpath = cache_dir() / "repoadv" / "unreviewed.json"
    misses = read_json(mpath) or {}
    if offline or time.time() - misses.get(ghsa, 0) < _REVIEWED_MISS_TTL:
        return False
    import urllib.error
    from .osv import API
    try:
        rec = get_json(f"{API}/v1/vulns/{ghsa}")
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            return False
        misses[ghsa] = time.time()
        write_json(mpath, misses)
        return False
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return False
    rec["_fetched_at"] = time.time()
    write_json(cache_dir() / "osv" / f"{ghsa}.json", rec)
    return True


def advisories(deps: list[Dep], *, known: list[Advisory] = (), offline: bool = False) -> list[Advisory]:
    """Repository advisories covering these deps that OSV did not return (`known`)."""
    if not enabled() or not deps:
        return []
    if not offline and not github.token():
        logger.warning("repository advisories skipped: no GitHub token (set SSVC_GITHUB_TOKEN)")
        return []
    seen = {}
    for a in known:
        seen.setdefault((a.ecosystem, a.package, a.version), set()).update(i.upper() for i in a.ids)
    cpath = cache_dir() / "repoadv" / "repos.json"
    rcache = read_json(cpath) or {}
    deps = [d for d in deps if d.version]
    with ThreadPoolExecutor(_WORKERS) as ex:
        repos = list(ex.map(lambda d: repo_for(d, rcache, offline=offline), deps))
    if not offline:
        write_json(cpath, rcache)
    by_repo: dict[tuple[str, str], list[Dep]] = {}
    for d, r in zip(deps, repos):
        if r:
            by_repo.setdefault(r, []).append(d)

    def fetch(r):
        try:
            return r, list_advisories(*r, offline=offline)
        except github.RateLimited:
            raise
        except Exception as exc:  # noqa: BLE001 — one unreadable repo must not sink the feed
            logger.debug("repoadv: %s/%s unreadable (%s)", *r, exc)
            return r, []

    out = []
    try:
        with ThreadPoolExecutor(_WORKERS) as ex:
            lists = list(ex.map(fetch, by_repo))
    except github.RateLimited as rl:
        logger.warning("repository advisories incomplete: GitHub rate limit (resets %s)",
                       time.strftime("%H:%M", time.localtime(rl.reset)))
        return out
    for r, advs in lists:
        for adv in advs:
            for d in by_repo[r]:
                covers, patched, read = _matches(adv, d)
                if not covers:
                    continue
                ids = {i.upper() for i in (adv.get("cve_id"), adv.get("ghsa_id")) if i}
                if ids & seen.get((d.ecosystem, d.name, d.version), set()):
                    continue                     # OSV already has it: its row stands
                if reviewed(adv.get("ghsa_id"), offline=offline):
                    continue                     # reviewed record exists: its ranges decide, not the repo's
                a = _advisory(adv, d, patched)
                if not read:
                    a.details = ("[doublestrain: the advisory's version range could not be read, so this "
                                 "version is treated as affected] " + a.details)
                out.append(a)
                seen.setdefault((d.ecosystem, d.name, d.version), set()).update(ids)
    return out

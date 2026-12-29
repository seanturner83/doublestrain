"""doublestrain drain — grade an organisation's open Dependabot alerts.

  alerts (+ open Dependabot PRs) -> one record per (repo, manifest, package, locked version)
    -> the same judge / KEV / EPSS / SSVC path as `scan` -> a run dir, and optional PR actions

Input is read-only: `--org ORG` (every repo's open alerts) or `--repo owner/name`
(repeatable). A token that can read Dependabot alerts is enough (the security manager role,
or a fine-grained token with "Dependabot alerts: read"); nothing is pushed or commented
unless `--apply` says so, and `--apply` is refused when the token lacks push permission.

An alert names a manifest and a package, not the locked version. The version comes from the
lockfile next to that manifest: in the local clone under `--checkouts DIR` (`DIR/<repo>`)
when there is one, else from the manifest files fetched through the API (text only; nothing
is installed or built). An alert whose version can't be read (an unpinned requirements.txt,
a pom.xml, an ecosystem with no reader) is still graded, with reachability unavailable, and
listed as "blind".

In a monorepo the alert's manifest path decides the app. The exposure map
(`--exposure-map`, TSV or TOML) is keyed by `repo` or `repo:subdir`; the longest subdir that
prefixes the manifest path wins, then the bare repo, and a miss is `unknown` and reported.
Judges run in `<checkout>/<manifest directory>`. Without a checkout no judge runs: the
reachability is `unavailable`, never `not_reachable`.

Writes runs/drain-<ts>-<name>/{results.jsonl, digest.txt, summary.json, report.html} as
`scan` does, plus sweep.jsonl (the records, in the sweep shape), map-misses.tsv (keys to add
to the exposure map) and actions.jsonl (what `--apply` did, or under `--dry-run` would do).

Network: api.github.com gets the token; OSV gets package names + versions; KEV/EPSS get CVE
ids; a judge backend gets what that judge always gets. --offline uses only the caches.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from . import accounting, github, names
from .scan import add_judge_args, apply_judge_env, grade_rows, judge_records, write_run
from .sweep import ExposureMap

# GitHub advisory ecosystem -> (OSV ecosystem, doublestrain ecosystem)
ECOSYSTEMS = {"npm": ("npm", "npm"), "pip": ("PyPI", "pypi"), "go": ("Go", "go"), "rust": ("crates.io", "cargo"),
              "composer": ("Packagist", "composer"), "rubygems": ("RubyGems", "rubygems"), "maven": ("Maven", "maven")}
# the ecosystem segment of a Dependabot branch -> GitHub advisory ecosystem
BRANCH_ECOSYSTEMS = {"npm_and_yarn": "npm", "bun": "npm", "pip": "pip", "uv": "pip", "go_modules": "go",
                     "cargo": "rust", "composer": "composer", "bundler": "rubygems", "maven": "maven", "gradle": "maven"}
# files a lock reader wants next to the manifest, when the manifests come from the API
_COMPANIONS = {"package-lock.json": ("package.json",), "yarn.lock": ("package.json",), "pnpm-lock.yaml": ("package.json",),
               "bun.lock": ("package.json",), "package.json": ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"),
               "Cargo.lock": ("Cargo.toml",), "Cargo.toml": ("Cargo.lock",),
               "composer.lock": ("composer.json",), "composer.json": ("composer.lock",),
               "Gemfile.lock": ("Gemfile",), "Gemfile": ("Gemfile.lock",),
               "go.sum": ("go.mod",), "go.mod": ("go.sum",),
               "poetry.lock": ("pyproject.toml",), "uv.lock": ("pyproject.toml",), "Pipfile": ("Pipfile.lock",),
               "pyproject.toml": ("uv.lock", "poetry.lock")}
DEPENDABOT = "dependabot[bot]"
MARKER = "<!-- doublestrain:ssvc -->"
LABELS = {"Act": "ssvc:act", "Attend": "ssvc:attend", "Track": "ssvc:track"}
APPLY = ("labels", "comments", "close-track")
_SEVERITY = {"low": 1, "medium": 2, "moderate": 2, "high": 3, "critical": 4}
_RANK = {"Act": 0, "Attend": 1, "Track": 2}


def _s(v, n: int = 400) -> str:
    return v[:n] if isinstance(v, str) else ""


def _d(v) -> dict:
    return v if isinstance(v, dict) else {}


# --- alerts ------------------------------------------------------------------------

@dataclass
class Alert:
    repo: str                    # owner/name
    number: int
    url: str
    ecosystem: str               # GitHub's name: npm | pip | go | rust | composer | rubygems | maven | ...
    package: str
    manifest_path: str
    scope: str = ""              # runtime | development | "" (GitHub didn't say)
    relationship: str = ""       # direct | transitive | unknown
    ids: list[str] = field(default_factory=list)       # CVEs first, then GHSA
    summary: str = ""
    description: str = ""
    severity: str = ""
    vulnerable_range: str = ""
    fixed: list[str] = field(default_factory=list)
    cwes: list[str] = field(default_factory=list)
    created_at: str = ""


def parse_alert(a: dict, repo: str | None = None) -> Alert | None:
    """One Dependabot alert as GitHub returns it (untrusted strings, capped). `repo`: the
    repository asked for; the organisation endpoint carries it in each alert."""
    dep, adv, vuln = _d(a.get("dependency")), _d(a.get("security_advisory")), _d(a.get("security_vulnerability"))
    pkg = _d(dep.get("package"))
    full = repo or _s(_d(a.get("repository")).get("full_name"), 200)
    owner, _, name = full.partition("/")
    if not (isinstance(a.get("number"), int) and _s(pkg.get("name")) and github.OWNER.fullmatch(owner)
            and github.REPO.fullmatch(name) and not set(name) <= {"."}):
        return None                           # the repo name becomes a directory and a URL segment
    ids = {_s(i.get("value"), 60) for i in adv.get("identifiers") or [] if isinstance(i, dict)}
    ids |= {_s(adv.get("ghsa_id"), 60), _s(adv.get("cve_id"), 60)}
    ids = sorted((i for i in ids if re.fullmatch(r"(?:CVE|GHSA|PYSEC|RUSTSEC|GO|MAL)-[A-Za-z0-9-]{4,40}", i)),
                 key=lambda x: (not x.startswith("CVE-"), x))
    fixed = _s(_d(vuln.get("first_patched_version")).get("identifier"), 80)
    return Alert(repo=full, number=a["number"], url=_s(a.get("html_url")), ecosystem=_s(pkg.get("ecosystem"), 40).lower(),
                 package=_s(pkg.get("name")), manifest_path=_s(dep.get("manifest_path")).lstrip("/"),
                 scope=_s(dep.get("scope"), 20), relationship=_s(dep.get("relationship"), 20), ids=ids,
                 summary=github.safe_text(_s(adv.get("summary"), 400)),
                 description=github.safe_text(_s(adv.get("description"), 4000), 4000),
                 severity=_s(vuln.get("severity") or adv.get("severity"), 20).lower(),
                 vulnerable_range=_s(vuln.get("vulnerable_version_range"), 200), fixed=[fixed] if fixed else [],
                 cwes=[_s(c.get("cwe_id"), 20) for c in adv.get("cwes") or [] if isinstance(c, dict) and c.get("cwe_id")],
                 created_at=_s(a.get("created_at"), 40))


def fetch_alerts(org: str | None, repos: list[str], *, offline: bool = False) -> list[Alert]:
    raw: list[tuple[dict, str | None]] = []
    if org:
        raw += [(a, None) for a in github.dependabot_alerts(org=org, offline=offline)]
    for full in repos:
        owner, _, name = full.partition("/")
        raw += [(a, full) for a in github.dependabot_alerts(owner=owner, name=name, offline=offline)]
    seen, out = set(), []
    for a, full in raw:
        al = parse_alert(a, full)
        if al and (al.repo.lower(), al.number) not in seen:
            seen.add((al.repo.lower(), al.number))
            out.append(al)
    return sorted(out, key=lambda x: (x.repo.lower(), x.number))


# --- Dependabot pull requests --------------------------------------------------------

@dataclass
class Bump:
    """An open Dependabot pull request: what it says it bumps, and where."""
    repo: str
    number: int
    url: str
    branch: str
    ecosystem: str               # GitHub advisory ecosystem
    directory: str | None        # "" = the repo root; None = the PR doesn't say (a multi-directory group)
    packages: list[str]
    labels: list[str] = field(default_factory=list)
    created_at: str = ""


_TITLE_DIR = re.compile(r"\bin (/\S*?)(?: with \d+ updates?)?\s*$")
_TITLE_PKG = re.compile(r"\b[Bb]umps? (\S+) (?:and \S+ )?from\b|\b[Uu]pdates? (\S+) requirement\b")
_BODY_PKG = re.compile(r"^(?:Bumps|Updates) (?:\[([^\]\n]{1,214})\]|`([^`\n]{1,214})`|(\S+)(?= from ))", re.M)


def branch_slug(package: str) -> str:
    """A package name as Dependabot spells it in a branch (`@scope/name` -> `scope/name`,
    `group:artifact` -> `group-artifact`)."""
    return re.sub(r"[\[\]]", "", package.replace("@", "").replace(":", "-"))


def parse_pull(repo: str, p: dict) -> Bump | None:
    """A pull request (github.pulls) as a Bump, when Dependabot opened it for an ecosystem
    we map. The directory comes from the title (`... in /apps/web`), the packages from the
    title and the body's `Bumps [pkg]` / `Updates `pkg`` lines; the branch is matched against
    each alert in `links`, since both its directory and its package can hold slashes."""
    if p.get("author") != DEPENDABOT or not p.get("branch", "").startswith("dependabot/"):
        return None
    eco = BRANCH_ECOSYSTEMS.get(p["branch"].split("/")[1] if p["branch"].count("/") >= 2 else "")
    if not eco:
        return None
    title, body = p.get("title") or "", p.get("body") or ""
    m = _TITLE_DIR.search(title)
    directory = m.group(1).strip("/") if m else (None if re.search(r"\bacross \d+ director", title) else "")
    pkgs = [x for m in _TITLE_PKG.finditer(title) for x in m.groups() if x]
    pkgs += [x for m in _BODY_PKG.finditer(body) for x in m.groups() if x]
    return Bump(repo=repo, number=p["number"], url=p.get("url") or "", branch=p["branch"], ecosystem=eco,
                directory=directory, packages=list(dict.fromkeys(pkgs)), labels=list(p.get("labels") or []),
                created_at=p.get("created_at") or "")


def links(bump: Bump, ecosystem: str, package: str, dirs: set[str], only_dir: bool = False) -> bool:
    """Does this pull request bump `package` of `ecosystem` in one of `dirs` (the manifest's
    directory, or its app's)? The package must be one the title or body names, and the place
    must agree: by branch (`dependabot/<eco>/<dir>/<pkg>-<version>`) or by the title's directory. `only_dir`: the alert's is the only
    directory in the repo holding this package, which settles a PR that names none."""
    if bump.ecosystem != ecosystem:
        return False
    eco = ECOSYSTEMS.get(ecosystem, ("", ""))[1]
    rest = bump.branch.split("/", 2)[2] if bump.branch.count("/") >= 2 else ""
    by_branch = False
    for d in dirs:
        want = (d + "/" if d else "") + branch_slug(package) + "-"
        by_branch = by_branch or (rest.lower().startswith(want.lower()) and bool(re.match(r"v?\d", rest[len(want):])))
    if not bump.packages:                 # nothing readable in the title or body: the branch alone
        return by_branch
    if not any(names.same(p, package, eco) or p.lower() == package.lower() for p in bump.packages):
        return False                      # `foo-2-bar-1.0` is not a bump of `foo`
    return by_branch or bump.directory in dirs or (bump.directory is None and only_dir)


def fetch_bumps(repos, *, offline: bool = False) -> dict[str, list[Bump]]:
    out = {}
    for full in sorted(repos):
        owner, _, name = full.partition("/")
        try:
            out[full] = [b for p in github.pulls(owner, name, offline=offline) if (b := parse_pull(full, p))]
        except github.GitHubError as exc:
            print(f"pull requests of {full}: {exc} (its alerts are graded without their PRs)", file=sys.stderr)
            out[full] = []
    return out


# --- locked versions ---------------------------------------------------------------

def app_dir(manifest_path: str) -> str:
    """The directory judges and lock readers treat as the app: the manifest's directory, or
    its parent for a requirements file kept in `requirements/`."""
    parts = manifest_path.split("/")[:-1]
    if parts and parts[-1] == "requirements" and manifest_path.endswith(".txt"):
        parts = parts[:-1]
    return "/".join(parts)


def checkout_dir(checkouts: Path | None, repo: str, sub: str) -> Path | None:
    """`<checkouts>/<repo short name>/<sub>` when it is a directory inside that clone."""
    if checkouts is None:
        return None
    root = checkouts / repo.split("/")[-1]
    try:
        d = (root / sub).resolve()
        return d if d.is_dir() and d.is_relative_to(root.resolve()) else None
    except OSError:
        return None


def manifests_root() -> Path:
    return Path(os.environ.get("SSVC_DRAIN_CACHE", "~/.cache/ssvc-triage/drain")).expanduser()


def fetch_manifests(repo: str, manifest_path: str, *, offline: bool = False) -> Path | None:
    """The alert's manifest and the files its lock reader wants beside it, read through the
    API into a private directory laid out like the repo. -> that copy's app directory, or
    None when the manifest can't be read."""
    owner, _, name = repo.partition("/")
    segs = github.split_path(manifest_path)
    base = "/".join(segs[:-1])
    wanted = [manifest_path] + [f"{base}/{c}".lstrip("/") for c in _COMPANIONS.get(segs[-1], ())]
    root = manifests_root() / owner / name
    got = False
    for i, path in enumerate(wanted):
        try:
            data = github.file(owner, name, path, offline=offline)
        except github.GitHubError as exc:
            if i == 0:
                raise
            print(f"{repo}:{path}: {exc}", file=sys.stderr)
            data = None
        dest = root / path
        if data is None:
            dest.unlink(missing_ok=True)       # a companion that is gone upstream must not linger
            continue
        dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not dest.is_file() or dest.read_bytes() != data:      # an unchanged file keeps its mtime (lock caches)
            dest.write_bytes(data)
            dest.chmod(0o600)
        got = got or i == 0
    if not got:
        return None
    d = root / app_dir(manifest_path)
    return d if d.is_dir() else None


class Locks:
    """Locked versions per app directory, read once each by `osv.find_deps`."""

    def __init__(self, checkouts: Path | None, *, fetch: bool = True, offline: bool = False):
        self.checkouts, self.fetch, self.offline = checkouts, fetch, offline
        self._deps: dict[tuple[str, str], tuple[list, str, bool]] = {}

    def deps(self, repo: str, manifest_path: str) -> tuple[list, str, bool]:
        """-> (deps, why there are none, read from a checkout?)."""
        from . import osv
        sub = app_dir(manifest_path)
        key = (repo.lower(), sub)
        if key in self._deps:
            return self._deps[key]
        root, local, why = checkout_dir(self.checkouts, repo, sub), True, ""
        if root is None:
            local = False
            if not self.fetch:
                why = "no checkout, and manifests are not fetched (--no-fetch-manifests)"
            else:
                try:
                    root = fetch_manifests(repo, manifest_path, offline=self.offline)
                    why = "" if root else f"{manifest_path} could not be read through the API"
                except github.GitHubError as exc:
                    why = f"{manifest_path}: {exc}"
        deps = []
        if root is not None:
            try:
                deps, used = osv.find_deps(root)
                why = "" if used else f"no lockfile next to {manifest_path}"
            except Exception as exc:  # noqa: BLE001 — a lock we can't read is a blind alert, not a crash
                why = f"{manifest_path} could not be read ({type(exc).__name__}: {str(exc)[:120]})"
        self._deps[key] = (deps, why, local and root is not None)
        return self._deps[key]


def _in_range(version: str, rng: str) -> bool:
    """Is `version` inside GitHub's `vulnerable_version_range`? Unreadable counts as inside."""
    from .repoadv import _cmp, _parse_range
    alts = _parse_range(rng.strip()) if rng.strip() else None
    if alts is None:
        return True
    try:
        return any(all(_cmp(version, op, b) for op, b in alt) for alt in alts)
    except (ValueError, TypeError):
        return True


def locked(alert: Alert, deps: list) -> tuple[list, str]:
    """The locked copies of the alert's package that its range covers -> (deps, why none)."""
    osv_eco, eco = ECOSYSTEMS[alert.ecosystem]
    mine = [d for d in deps if d.ecosystem == osv_eco
            and (names.same(d.name, alert.package, eco)
                 or (eco == "go" and alert.package.startswith(d.name + "/")))]
    if not mine:
        return [], f"{alert.package} has no pinned version in {alert.manifest_path}"
    hit = [d for d in mine if _in_range(d.version, alert.vulnerable_range)]
    if not hit:
        return [], (f"{alert.package} is locked at {', '.join(sorted({d.version for d in mine}))}, outside the alert's "
                    f"range ({alert.vulnerable_range}): a stale alert, or another lockfile")
    return hit, ""


# --- records -----------------------------------------------------------------------

def _advisory_text(summary: str, details: str) -> str:
    return (summary + (" — " if summary and details else "") + details)[:600]


def _osv_advisories(deps: list, offline: bool) -> dict:
    """(ecosystem, name, version) -> the OSV advisories for that locked version: the
    advisory database's affected functions, fix versions and malware markers, which the
    alert doesn't carry. OSV being unreachable leaves the alert's own text."""
    from . import osv
    uniq = list({(d.ecosystem, d.name, d.version): d for d in deps}.values())
    try:
        advs = osv.advisories(uniq, offline=offline) if uniq else []
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        print(f"OSV unreachable ({exc}); grading on the alerts' own advisory text", file=sys.stderr)
        advs = []
    out: dict = {}
    for a in advs:
        out.setdefault((a.ecosystem, a.package, a.version), []).append(a)
    return out


def build_records(alerts: list[Alert], bumps: dict[str, list[Bump]], em: ExposureMap | None, locks: Locks, *,
                  offline: bool = False, prod_only: bool = False) -> tuple[list[dict], dict]:
    """Sweep records, one per (repo, manifest path, package, locked version) carrying every
    alert on it, and what was set aside on the way: blind alerts (still records, with no
    version), exposure-map misses, dev records dropped under --prod-only."""
    from . import imagedeps, osv
    from .judges import malware
    groups: dict[tuple, dict] = {}            # (repo, manifest, eco, package, version) -> {"dep", "alerts", "blind"}
    for al in alerts:
        why, hit, local = "", [], False
        if al.ecosystem not in ECOSYSTEMS:
            why = f"ecosystem {al.ecosystem or '?'} has no reader"
        else:
            try:
                github.split_path(al.manifest_path)
            except github.GitHubError:
                why = f"manifest path {al.manifest_path!r} is not usable"
        if not why:
            deps, why, local = locks.deps(al.repo, al.manifest_path)
            if not why:
                hit, why = locked(al, deps)
        for d in hit or [None]:
            key = (al.repo, al.manifest_path, al.ecosystem, d.name if d else al.package, d.version if d else "")
            g = groups.setdefault(key, {"dep": d, "alerts": [], "blind": "", "local": local})
            g["alerts"].append(al)
            g["blind"] = g["blind"] or why
    known = _osv_advisories([g["dep"] for g in groups.values() if g["dep"]], offline)
    dirs_of: dict[tuple, set] = {}
    for (repo, mp, eco, pkg, _v) in groups:
        dirs_of.setdefault((repo, eco, pkg), set()).add(app_dir(mp))

    records, blind, misses, dev_skipped = [], [], {}, 0
    for (repo, mp, gh_eco, pkg, version), g in sorted(groups.items()):
        d, als = g["dep"], sorted(g["alerts"], key=lambda a: a.number)
        osv_eco, eco = ECOSYSTEMS.get(gh_eco, ("", gh_eco))
        sub = app_dir(mp)
        entry = em.classify(repo, mp) if em else None
        if entry is None or entry["class"] == "unknown":     # an unfilled map-misses.tsv line is still a miss
            misses.setdefault((repo, sub), []).extend(a.number for a in als)
        # dev or production: the alert's scope; an app whose platform build installs and serves
        # devDependencies says so in the map (prod_scope: all); where the app has a production
        # Dockerfile, the lock readers' image rule (imagedeps) decides instead
        dev, dev_source = all(a.scope == "development" for a in als), "alert"
        root = checkout_dir(locks.checkouts, repo, sub)
        if d is not None and g["local"] and root is not None and imagedeps.has_image(root):
            dev, dev_source = bool(d.dev), "image"
        elif entry and entry.get("prod_scope") == "all" and dev:
            dev, dev_source = False, "exposure-map"
        if dev and prod_only:
            dev_skipped += 1
            continue
        mine = known.get((osv_eco, d.name, d.version), []) if d else []
        entries, malicious, suspected, hints, checks = [], False, False, [], []
        for a in als:
            o = next((x for x in mine if set(x.ids) & set(a.ids)), None)
            ids = sorted(set(a.ids) | set(o.ids if o else ()), key=lambda x: (not x.startswith("CVE-"), x))
            summary, details = (o.summary or a.summary, o.details or a.description) if o else (a.summary, a.description)
            cwes = sorted(set(a.cwes) | set(o.cwes if o else ()))
            mal = bool(o and o.malicious) or "CWE-506" in cwes or any(i.startswith("MAL-") for i in ids)
            sus = (malware.assess(pkg, summary, details, cwes) if not mal
                   else {"suspected": False, "hints": [], "check": None})
            malicious, suspected = malicious or mal, suspected or sus["suspected"]
            hints += [h for h in sus["hints"] if h not in hints]
            checks.append(sus["check"])
            symbols = (o.functions if o else []) or osv.guess_symbols(
                osv.Advisory(ids=ids, package=pkg, version=version, ecosystem=osv_eco, summary=summary, details=details))
            entries.append({"number": a.number, "url": a.url, "ids": ids,
                            "advisory_summary": ((f"[affects only {', '.join(o.platforms)}] " if o and o.platforms else "")
                                                 + _advisory_text(summary, details))[:600],
                            "vuln_symbols": symbols,
                            "vuln_symbols_source": ("go-vulndb-imports" if o and o.functions and osv_eco == "Go"
                                                    else "osv-affected-functions" if o and o.functions else "heuristic"),
                            "severity": (a.severity or (o.severity if o else "")).upper(),
                            "fixed": sorted(set(a.fixed) | set(o.fixed if o else ())), "created_at": a.created_at})
        dirs = {sub, "/".join(mp.split("/")[:-1])}
        prs = sorted((b for b in bumps.get(repo, [])
                      if links(b, gh_eco, pkg, dirs, only_dir=len(dirs_of[(repo, gh_eco, pkg)]) == 1)),
                     key=lambda b: -b.number)
        pr = prs[0] if prs else None
        sev = max((e["severity"] for e in entries), key=lambda s: _SEVERITY.get(s.lower(), 0))
        ws = None
        if d is not None and osv_eco == "crates.io" and root is not None:
            from . import cargo
            ws = cargo.load(root)
        facts = {"package": pkg, "version": version, "ecosystem": eco, "is_go": False,
                 "created_at": min((e["created_at"] for e in entries if e["created_at"]), default=""),
                 "advisories": [sorted({i for e in entries for i in e["ids"]}, key=lambda x: (not x.startswith("CVE-"), x)),
                                [pkg]],
                 "advisory_summary": entries[0]["advisory_summary"],
                 "vuln_symbols": list(dict.fromkeys(s for e in entries for s in e["vuln_symbols"])),
                 "vuln_symbols_source": entries[0]["vuln_symbols_source"],
                 "fixed": sorted({f for e in entries for f in e["fixed"]}), "severity": sev,
                 "direct": (d.direct if d is not None and g["local"]
                            else {"direct": True, "transitive": False}.get(als[0].relationship)),
                 "dev": dev, "dev_source": dev_source,
                 "malicious": malicious, "suspected_malicious": suspected, "malware_hints": hints,
                 "malware_check": next((c for c in checks if c), None), "advisory_origin": "dependabot-alert",
                 **({"import_name": cargo.ident(pkg, ws)} if ws is not None else {}),
                 "repo": repo, "manifest_path": mp, "app_dir": sub, "exposure": entry["class"] if entry else "unknown",
                 "alerts": entries, "pr_number": pr.number if pr else None, "pr_url": pr.url if pr else None,
                 "pr_numbers": [b.number for b in prs], "blind": g["blind"] or None}
        records.append({"kind": "keep", "pr": f"{repo}#{pr.number}" if pr else repo, "facts": facts})
        if g["blind"]:
            blind.append({"repo": repo, "manifest_path": mp, "package": pkg, "alerts": [a.number for a in als],
                          "why": g["blind"]})
    return records, {"blind": blind, "dev_skipped": dev_skipped,
                     "map_misses": [{"repo": r, "subdir": s, "key": f"{r.split('/')[-1]}:{s}" if s else r.split("/")[-1],
                                     "alerts": sorted(ns)} for (r, s), ns in sorted(misses.items())]}


# --- the funnel and the digest -----------------------------------------------------

def funnel(alerts: list[Alert], rows: list[dict], bumps: dict[str, list[Bump]]) -> dict:
    """Per repo: alerts in, package versions graded, how many were blind or had no checkout,
    how reachability settled, and the decisions."""
    out = {}
    for repo in sorted({a.repo for a in alerts}):
        rs = [r for r in rows if r["repo"] == repo]
        reach = Counter(r["reachability"] for r in rs)
        by = Counter(r["decision"] for r in rs)
        out[repo] = {"alerts": sum(a.repo == repo for a in alerts), "records": len(rs),
                     "blind": sum(1 for r in rs if r.get("blind")),
                     "map_miss": sum(1 for r in rs if r.get("exposure") == "unknown"),
                     "judged": sum(1 for r in rs if r.get("judge")),
                     "reachable": reach.get("reachable", 0), "not_reachable": reach.get("unreachable", 0),
                     "unresolved": reach.get("unavailable", 0) + reach.get("unscanned", 0),
                     "dependabot_prs": len(bumps.get(repo, [])),
                     "prs_linked": len({r["pr_number"] for r in rs if r.get("pr_number")}),
                     "Act": by.get("Act", 0), "Attend": by.get("Attend", 0), "Track": by.get("Track", 0)}
    return out


_FUNNEL_COLS = (("alerts", "alerts"), ("records", "pkgs"), ("blind", "blind"), ("map_miss", "no-map"), ("judged", "judged"),
                ("reachable", "reach"), ("not_reachable", "not-reach"), ("unresolved", "open"), ("prs_linked", "PRs"),
                ("Act", "Act"), ("Attend", "Attend"), ("Track", "Track"))


def digest(rows: list[dict], name: str, prov: dict) -> str:
    d = prov["drain"]
    by = Counter(r["decision"] for r in rows)
    lines = [f"SSVC drain {name}: {d['alerts']} open Dependabot alerts in {len(d['funnel'])} repos, "
             f"{len(rows)} package versions — Act {by.get('Act', 0)} · Attend {by.get('Attend', 0)} · Track {by.get('Track', 0)}"]
    if over := (prov.get("claude_spend") or {}).get("over_budget"):
        lines.append(f"BUDGET: claude budget spent (${prov['claude_spend']['usd']:.2f}); {over} claude call"
                     f"{'s' if over != 1 else ''} not made: those rows are unresolved unless another tier settled them. "
                     f"Rerun with a higher --claude-budget (answers so far are cached)")
    for tier in ("Act", "Attend", "Track"):
        rs = [r for r in rows if r["decision"] == tier]
        if not rs:
            continue
        lines.append(f"\n{tier} ({len(rs)})")
        for r in rs:
            reach = r["reachability"] + (f" ({r['reach_source']}@{r['reach_confidence']:.2f})"
                                         if r["reach_source"] and r["reach_confidence"] is not None else "")
            ep = (f"epss {r['epss']:.3f} p{100 * r['epss_percentile']:.0f}"
                  if r["epss"] is not None and r["epss_percentile"] is not None else "epss ?")
            flags = "".join([" MALWARE" if r.get("malicious") else "", " SUSPECTED-MALWARE" if r.get("suspected_malicious") else "",
                             " KEV" if r["kev"] else "", " dev" if r["dev"] else "", " BLIND" if r.get("blind") else ""])
            where = f"{r['repo']}:{r['manifest_path']}"
            pv = f"{r['package']}@{r['version'] or '?'}"
            pr = f" PR #{r['pr_number']}" if r.get("pr_number") else ""
            lines.append(f"  {where:<44} {pv:<28} {r['ids'][0] if r['ids'] else '-':<20} {ep:<17} {reach:<30} "
                         f"alert {','.join('#' + str(n) for n in r['alerts'])}{pr}{flags}")
    width = max([len(r) for r in d["funnel"]] + [4])
    lines.append("\nPer repo\n  " + f"{'repo':<{width}} " + " ".join(f"{h:>9}" for _k, h in _FUNNEL_COLS))
    for repo, f in d["funnel"].items():
        lines.append("  " + f"{repo:<{width}} " + " ".join(f"{f[k]:>9}" for k, _h in _FUNNEL_COLS))
    if d["map_misses"]:
        n = sum(len(m["alerts"]) for m in d["map_misses"])
        lines.append(f"\nNot in the exposure map ({n} alerts graded as exposure `unknown`; add these keys, see map-misses.tsv)")
        for m in d["map_misses"]:
            lines.append(f"  {m['key']:<44} {len(m['alerts'])} alerts: {_numbers(m['alerts'])}")
    if d["blind"]:
        lines.append(f"\nBlind ({len(d['blind'])}: no locked version could be read, so no judge ran; graded on exposure and KEV/EPSS)")
        for b in d["blind"]:
            lines.append(f"  {b['repo']}:{b['manifest_path']}  {b['package']}  alert {_numbers(b['alerts'])}: {b['why']}")
    if d.get("dev_skipped"):
        lines.append(f"\n{d['dev_skipped']} development-only package versions skipped (--prod-only)")
    if d.get("no_checkout"):
        lines.append(f"\nNo checkout for {len(d['no_checkout'])} repos (reachability unavailable there): "
                     + ", ".join(d["no_checkout"][:20]) + (" …" if len(d["no_checkout"]) > 20 else ""))
    return "\n".join(lines)


def _numbers(ns: list[int], cap: int = 12) -> str:
    return ", ".join(f"#{n}" for n in ns[:cap]) + (f" … (+{len(ns) - cap})" if len(ns) > cap else "")


# --- pull-request actions (off unless --apply) --------------------------------------

def _fence(text: str, n: int = 1500) -> str:
    """Judge text for a comment: redacted, control characters stripped, and inside a code
    block, where an `@name` notifies nobody and markup is inert."""
    from .redact import redact
    return "```text\n" + github.safe_text(redact(text or ""), n).replace("```", "'''") + "\n```"


def _alert_links(r: dict) -> str:
    """Alerts as links: a bare `#7` in a comment would point at issue 7, not alert 7."""
    urls = list(r.get("alert_urls") or [])
    return ", ".join(f"[alert {n}]({urls[i]})" if i < len(urls) and re.fullmatch(r"https://github\.com/[\w./-]+", urls[i])
                     else f"alert {n}" for i, n in enumerate(r["alerts"][:20]))


def comment_body(pr_rows: list[dict]) -> str:
    """The one comment a pull request carries: decision, reason and reachability evidence
    for every package version the PR bumps. Found again by MARKER and edited in place."""
    worst = min(pr_rows, key=lambda r: _RANK[r["decision"]])["decision"]
    out = [MARKER, f"**SSVC: {worst}** (doublestrain)", ""]
    for r in sorted(pr_rows, key=lambda r: (_RANK[r["decision"]], r["package"])):
        ids = ", ".join(r["ids"][:6]) + (" …" if len(r["ids"]) > 6 else "")
        out += [f"`{r['package']}@{r['version'] or '?'}` in `{r['manifest_path']}`: **{r['decision']}**",
                f"- Advisories: {ids}",
                f"- Dependabot alerts: {_alert_links(r)}",
                f"- Exposure: `{r.get('exposure') or 'unknown'}`",
                "- Reason:", _fence(r["reason"], 600)]
        src = f", from `{r['reach_source']}`" if r.get("reach_source") else ""
        conf = f" at {r['reach_confidence']:.2f}" if r.get("reach_confidence") is not None else ""
        out.append(f"- Reachability: `{r['reachability']}`{src}{conf}")
        j = r.get("judge") if isinstance(r.get("judge"), dict) else None
        if r.get("blind"):
            out += ["- No judge ran: the locked version could not be read:", _fence(r["blind"], 300)]
        elif not j:
            out.append("- No reachability judge ran on this row (no checkout, or nothing for a judge to settle).")
        else:
            for part in r.get("advisory_verdicts") or []:      # several advisories: each one's own verdict
                out.append(f"  - {', '.join(part['ids'][:2])}: `{part['reachability']}`")
            if j.get("rationale"):
                out += ["- Judge rationale:", _fence(j["rationale"])]
            if j.get("evidence"):
                out += ["- Evidence:", _fence("\n".join(str(e) for e in j["evidence"][:12]))]
        out.append("")
    out.append("<sub>Act = patch now · Attend = schedule · Track = watch. A decision is a fixed tree over "
               "exploitability (KEV/EPSS), reachability and exposure.</sub>")
    return "\n".join(out)


def closable(pr_rows: list[dict], bump: Bump) -> tuple[bool, str]:
    """Close only a PR every part of which is Track because a judge's not_reachable was
    accepted (or govulncheck proved it). Never on exposure alone, and never a PR that also
    bumps something we hold no record for."""
    for r in pr_rows:
        if r["decision"] != "Track":
            return False, f"{r['package']} is {r['decision']}"
        if r["reachability"] != "unreachable" or not r.get("reach_source"):
            return False, f"{r['package']} is Track without an accepted not_reachable (reachability {r['reachability']})"
        if r.get("malicious") or r.get("suspected_malicious") or r.get("blind"):
            return False, f"{r['package']} is flagged"
    eco = ECOSYSTEMS[bump.ecosystem][1]
    extra = [p for p in bump.packages if not any(names.same(p, r["package"], eco) for r in pr_rows)]
    if extra or not bump.packages:
        return False, ("the PR also bumps " + ", ".join(extra[:4]) if extra else "the PR's packages could not be read")
    return True, "every package it bumps is Track on an accepted not_reachable"


def plan_actions(rows: list[dict], bumps: dict[str, list[Bump]], apply: set[str]) -> list[dict]:
    """What --apply would do, per linked pull request, in order: label, comment, close."""
    by_pr: dict[tuple, list[dict]] = {}
    for r in rows:
        for n in r.get("pr_numbers") or ([r["pr_number"]] if r.get("pr_number") else []):
            by_pr.setdefault((r["repo"], n), []).append(r)
    index = {(b.repo, b.number): b for bs in bumps.values() for b in bs}
    out = []
    for (repo, n), rs in sorted(by_pr.items()):
        bump = index[(repo, n)]
        worst = min(rs, key=lambda r: _RANK[r["decision"]])["decision"]
        base = {"repo": repo, "pr": n, "url": bump.url, "decision": worst}
        if "labels" in apply:
            want = LABELS[worst]
            drop = sorted(x for x in bump.labels if x in LABELS.values() and x != want)
            if want not in bump.labels or drop:
                out.append({**base, "action": "label", "add": [] if want in bump.labels else [want], "remove": drop})
        if "comments" in apply:
            out.append({**base, "action": "comment", "body": comment_body(rs)})
        if "close-track" in apply:
            ok, why = closable(rs, bump)
            out.append({**base, "action": "close" if ok else "keep-open", "why": why})
    return out


def describe(a: dict) -> str:
    head = f"{a['repo']}#{a['pr']} [{a['decision']}]"
    if a["action"] == "label":
        return f"{head} label: " + " ".join([f"+{x}" for x in a["add"]] + [f"-{x}" for x in a["remove"]])
    if a["action"] == "comment":
        return f"{head} comment: create or update the SSVC comment ({len(a['body'])} chars)"
    return f"{head} {a['action']}: {a['why']}"


def execute(a: dict) -> str:
    """Carry out one planned action -> what happened."""
    owner, _, name = a["repo"].partition("/")
    issue = ["repos", owner, name, "issues", str(a["pr"])]
    if a["action"] == "label":
        if a["add"]:
            github.send("POST", [*issue, "labels"], {"labels": a["add"]})
        for x in a["remove"]:
            github.send("DELETE", [*issue, "labels", x])
        return "labelled"
    if a["action"] == "comment":
        mine = next((c for c in github.get_all([*issue, "comments"], {"per_page": 100}, max_pages=20)
                     if isinstance(c, dict) and MARKER in (c.get("body") or "") and isinstance(c.get("id"), int)), None)
        if mine and mine.get("body") == a["body"]:
            return "comment unchanged"
        if mine:
            github.send("PATCH", ["repos", owner, name, "issues", "comments", str(mine["id"])], {"body": a["body"]})
            return "comment updated"
        github.send("POST", [*issue, "comments"], {"body": a["body"]})
        return "comment created"
    if a["action"] == "close":
        github.send("PATCH", ["repos", owner, name, "pulls", str(a["pr"])], {"state": "closed"})
        return "closed"
    return "left open"


def push_refusals(repos, *, offline: bool = False) -> list[str]:
    """The repos whose pull requests this token cannot change."""
    out = []
    for full in sorted(repos):
        owner, _, name = full.partition("/")
        try:
            ok = github.can_push(owner, name, offline=offline)
        except github.GitHubError:
            ok = False
        if not ok:
            out.append(full)
    return out


# --- main --------------------------------------------------------------------------

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--org", help="grade every open Dependabot alert in this organisation")
    ap.add_argument("--repo", action="append", default=[], metavar="OWNER/NAME",
                    help="grade this repository's open alerts (repeatable)")
    ap.add_argument("--checkouts", metavar="DIR",
                    help="local clones, DIR/<repo name>: lockfiles are read and judges run there. A repo with no "
                         "clone is graded with reachability unavailable")
    ap.add_argument("--exposure-map", metavar="PATH",
                    help="TSV (`key<TAB>class[<TAB>prod_scope]`) or TOML: `repo` or `repo:subdir` -> exposure class "
                         "(public-internet, sase-reachable, mesh-only, ...); `prod_scope` `all` for an app whose "
                         "build installs and serves devDependencies. A miss is `unknown` and is reported")
    ap.add_argument("--no-fetch-manifests", action="store_true",
                    help="don't read manifests through the API for repos with no checkout (their alerts are blind)")
    ap.add_argument("--prod-only", action="store_true", help="skip development-only dependencies")
    ap.add_argument("--apply", action="append", choices=APPLY, default=[], metavar="|".join(APPLY),
                    help="change linked Dependabot PRs (repeatable; default: change nothing). labels: ssvc:act / "
                         "ssvc:attend / ssvc:track. comments: one comment per PR, updated in place, with the decision, "
                         "reason and reachability evidence. close-track: close a PR only when everything it bumps is "
                         "Track on an accepted not_reachable. Refused if the token cannot push")
    ap.add_argument("--dry-run", action="store_true", help="with --apply: print what would change and change nothing")
    ap.add_argument("--name", help="name for the run and the report (default: the organisation, or the first repo)")
    ap.add_argument("--offline", action="store_true", help="GitHub, OSV and feeds from cache only")
    ap.add_argument("--out", default="runs")
    ap.add_argument("--report", metavar="PATH", help="also write the HTML report here")
    add_judge_args(ap)
    args = ap.parse_args(argv)
    if not args.org and not args.repo:
        ap.error("give --org ORG or --repo OWNER/NAME")
    for full in args.repo:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}", full):
            ap.error(f"--repo wants OWNER/NAME, not {full!r}")
    apply = set(args.apply)
    if args.dry_run and not apply:
        apply = set(APPLY)                    # a bare --dry-run previews everything
    if apply and args.offline and not args.dry_run:
        ap.error("--apply needs the network; drop --offline or add --dry-run")
    accounting.start("ssvc-drain")
    apply_judge_env(args)
    name = args.name or args.org or args.repo[0]
    checkouts = Path(args.checkouts).expanduser().resolve() if args.checkouts else None
    if checkouts is not None and not checkouts.is_dir():
        print(f"--checkouts {checkouts}: not a directory", file=sys.stderr)
        return 2
    if not github.token() and not args.offline:
        print("no GitHub token: set SSVC_GITHUB_TOKEN (see github.py); Dependabot alerts are never public", file=sys.stderr)
        return 2
    try:
        em = ExposureMap.load(args.exposure_map) if args.exposure_map else None
    except (OSError, ValueError) as exc:
        print(f"--exposure-map: {exc}", file=sys.stderr)
        return 2

    try:
        alerts = fetch_alerts(args.org, args.repo, offline=args.offline)
    except github.GitHubError as exc:
        print(f"Dependabot alerts: {exc}\nthe token needs read access to Dependabot alerts (the security manager "
              "role, or a fine-grained token with \"Dependabot alerts: read\")", file=sys.stderr)
        return 2
    repos = sorted({a.repo for a in alerts})
    print(f"alerts: {len(alerts)} open in {len(repos)} repos", flush=True)
    if not alerts:
        print("no open Dependabot alerts")
        return 0
    bumps = fetch_bumps(repos, offline=args.offline)
    print(f"dependabot PRs: {sum(map(len, bumps.values()))} open", flush=True)

    # before any judge spends anything: can the token do what --apply asks?
    acting = sorted(r for r in repos if bumps.get(r))
    refused = push_refusals(acting, offline=args.offline) if apply and acting else []
    if refused and not args.dry_run:
        print(f"--apply refused: the token has no push permission on {', '.join(refused)}.\n"
              "Labels, comments and closing need a token that can push to those repositories; a read-only "
              "(security manager) token can only grade. Nothing was changed. Rerun without --apply, or with "
              "--dry-run to see what would change.", file=sys.stderr)
        return 2

    locks = Locks(checkouts, fetch=not args.no_fetch_manifests, offline=args.offline)
    records, set_aside = build_records(alerts, bumps, em, locks, offline=args.offline, prod_only=args.prod_only)
    if not records:
        print("nothing to grade (every alert is on a development-only dependency; drop --prod-only to see them)")
        return 0

    def repo_of(rec):
        f = rec["facts"]
        d = None if f["blind"] else checkout_dir(checkouts, f["repo"], f["app_dir"])
        return str(d) if d else None

    no_checkout = sorted({r["facts"]["repo"] for r in records
                          if checkout_dir(checkouts, r["facts"]["repo"], r["facts"]["app_dir"]) is None})
    from .judges import get_judge, preflight
    from .judges.claude_code import SPEND
    try:
        judge = get_judge(args.judge if checkouts is not None else "null")
    except ValueError as exc:
        print(f"judge: {exc}", file=sys.stderr)
        return 2
    lines, down = preflight(judge)
    print("judge tiers:\n" + "\n".join(lines), flush=True)
    if down and args.require_tiers:
        print(f"tiers down: {', '.join(down)} (--require-tiers)", file=sys.stderr)
        return 2
    t0 = time.monotonic()
    judged = judge_records(records, judge, em, repo_of, args.workers)
    if judged is None:
        return 3
    rows, feed_prov = grade_rows(judged, "cache-only" if args.offline else args.enrich)

    actions = plan_actions(rows, bumps, apply) if apply else []
    prov = {"name": name, "judge": args.judge if checkouts is not None else "null",
            "exposure": f"map ({len(em.entries)} keys)" if em else "unknown (no --exposure-map)",
            "osv": {"deps": "—", "advisories": len(alerts), "vulnerable_packages": len(rows)},
            "feeds": feed_prov, "judge_wall_s": round(time.monotonic() - t0, 1), "tiers_down": down,
            "claude_spend": dict(SPEND), "usage": accounting.totals(),
            "drain": {"org": args.org, "repos": args.repo, "alerts": len(alerts),
                      "funnel": funnel(alerts, rows, bumps), "no_checkout": no_checkout if checkouts else [],
                      "apply": sorted(apply), "dry_run": bool(args.dry_run), **set_aside}}
    run_dir = Path(args.out) / f"drain-{datetime.now():%Y%m%d-%H%M%S}-{name.replace('/', '_')}"
    write_run(run_dir, rows, prov, digest(rows, name, prov), args.report)
    with open(run_dir / "sweep.jsonl", "w") as fh:
        for rec in records:
            fh.write(json.dumps(rec) + "\n")
    if set_aside["map_misses"]:
        (run_dir / "map-misses.tsv").write_text(
            "# keys the exposure map lacks: replace `unknown` with the app's exposure class\n"
            + "".join(f"{m['key']}\tunknown\t# {len(m['alerts'])} alerts in {m['repo']}\n" for m in set_aside["map_misses"]))

    if actions:
        print(f"\n{'[DRY-RUN] would change' if args.dry_run else 'Applying'} ({', '.join(sorted(apply))}):")
        if refused:
            print(f"  NOTE: --apply would be refused: no push permission on {', '.join(refused)}")
        failed = 0
        with open(run_dir / "actions.jsonl", "w") as fh:
            for a in actions:
                if args.dry_run:
                    result = "dry-run"
                    print(f"  [DRY-RUN] {describe(a)}")
                else:
                    try:
                        result = execute(a)
                    except github.GitHubError as exc:
                        result, failed = f"failed: {exc}", failed + 1
                    print(f"  {describe(a)} -> {result}")
                fh.write(json.dumps({**a, "result": result}) + "\n")
        if failed:
            print(f"{failed} action{'s' if failed != 1 else ''} failed", file=sys.stderr)
            return 1
    elif apply:
        print("\nno linked Dependabot PRs to change")
    return 0


if __name__ == "__main__":
    sys.exit(main())

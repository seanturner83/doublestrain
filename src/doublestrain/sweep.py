"""Sweep audit records -> SSVC Candidates.

One record per line, sweep JSONL shape:
  {"kind": "keep", "pr": "org/repo#N", "facts": {
      "package": ..., "is_go": bool, "created_at": ISO8601,
      "advisories": [[cve_aliases...], [affected_pkgs...]],
      "reachability": "reachable|unreachable|unscanned"   # optional, sweep's own verdict
      # optional judge context:
      "ecosystem": "npm|pypi|go", "import_name": ..., "vuln_symbols": [...],
      "advisory_summary": ...,
      # optional, from `doublestrain drain` (drain.py):
      "manifest_path": "apps/web/package-lock.json",   # decides the app in a monorepo
      "alerts": [{"number", "url", "ids", "summary", "vuln_symbols", ...}]}}   # one per advisory
"""
from __future__ import annotations

from .ssvc import Candidate, Reachability, gvc_reachability

_SWEEP_REACH = {"reachable": Reachability.REACHABLE,
                "unreachable": Reachability.UNREACHABLE,
                "unscanned": Reachability.UNSCANNED}


class ExposureMap:
    """Repo -> exposure class. A miss is 'unknown', never 'mesh-only'.

    Keys are a repo (`name` or `owner/name`) or one app inside it, `repo:subdir`. For a
    monorepo the manifest path decides the app: the longest `repo:subdir` whose subdir is a
    directory prefix of the path wins, then the bare repo. A value is an exposure class, or
    {"class": ..., "prod_scope": "all"} for an app whose platform build installs
    devDependencies and serves them (`drain`)."""

    def __init__(self, entries):
        self.entries = {}
        for k, v in (entries or {}).items():
            e = {"class": v} if isinstance(v, str) else dict(v)
            if "class" not in e and "exposure" in e:
                e["class"] = e.pop("exposure")
            if not isinstance(e.get("class"), str) or not e["class"].strip():
                raise ValueError(f"exposure map: {k!r} has no exposure class")
            e["class"] = e["class"].strip()
            if e.get("prod_scope") not in (None, "", "all", "runtime"):
                raise ValueError(f"exposure map: {k!r}: prod_scope is 'all' or 'runtime', not {e['prod_scope']!r}")
            repo, _, sub = str(k).strip().partition(":")
            key = repo.strip().strip("/").lower() + (":" + sub.strip().strip("/") if sub.strip().strip("/") else "")
            self.entries[key] = e

    @classmethod
    def load(cls, path) -> "ExposureMap":
        """A TSV (`key<TAB>class[<TAB>prod_scope]`, `#` comments) or a TOML file whose
        top-level keys are the map keys and whose values are a class or a table with `class`
        (or `exposure`) and optionally `prod_scope`."""
        from pathlib import Path
        p = Path(path).expanduser()
        text = p.read_text()
        if p.suffix.lower() == ".toml":
            import tomllib
            try:
                return cls(tomllib.loads(text))
            except tomllib.TOMLDecodeError as exc:
                raise ValueError(f"exposure map {p}: {exc}") from exc
        entries = {}
        for n, ln in enumerate(text.splitlines(), 1):
            ln = ln.split("#", 1)[0].rstrip()
            if not ln.strip():
                continue
            cols = [c.strip() for c in (ln.split("\t") if "\t" in ln else ln.split())]
            if len(cols) < 2 or len(cols) > 3:
                raise ValueError(f"exposure map {p}:{n}: want `key<TAB>class[<TAB>prod_scope]`")
            entries[cols[0]] = {"class": cols[1],
                                **({"prod_scope": cols[2].removeprefix("prod_scope=")} if len(cols) == 3 else {})}
        return cls(entries)

    def classify(self, repo, path: str = "") -> dict | None:
        """The entry for `repo` (short or `owner/name`) and, in a monorepo, the manifest at
        `path`: {"class", "key", optional "prod_scope"}; None on a miss."""
        full = repo.strip("/").lower()
        names = [full] if "/" not in full else [full, full.split("/")[-1]]
        parts = [x for x in path.split("/")[:-1] if x and x != "."]
        for n in range(len(parts), 0, -1):
            for name in names:
                if e := self.entries.get(f"{name}:{'/'.join(parts[:n])}"):
                    return {**e, "key": f"{name}:{'/'.join(parts[:n])}"}
        for name in names:
            if e := self.entries.get(name):
                return {**e, "key": name}
        return None


def exposure_for(em, repo, path: str = "") -> str:
    c = em.classify(repo, path) if em else None
    return c["class"] if c else "unknown"


def parse_pr(pr: str) -> tuple[str, int]:
    repo = pr.split("#")[0]
    try:
        return repo, int(pr.split("#")[1])
    except (IndexError, ValueError):
        return repo, 0


def candidate_from_record(r: dict, em=None, *, use_sweep_reachability=True) -> Candidate:
    facts = r.get("facts") or {}
    repo, num = parse_pr(r["pr"])
    pkg = facts.get("package", "")
    reach, _osvs = gvc_reachability(repo, pkg)
    source = "govulncheck" if reach != Reachability.UNAVAILABLE else ""
    rule = facts.get("reach_source") == "runtime-rule"     # runtimes.records: a fact, not a sweep guess
    if reach == Reachability.UNAVAILABLE and (use_sweep_reachability or rule):
        # non-Go (or a cache miss on Go): the sweep's own verdict carries it
        reach = _SWEEP_REACH.get(facts.get("reachability", ""), Reachability.UNAVAILABLE)
        source = (facts.get("reach_source") or "sweep") if reach != Reachability.UNAVAILABLE else ""
    # One advisory per record: [aliases, affected_pkgs] -> one (aliases, affected) tuple.
    advs = facts.get("advisories", [])
    return Candidate(repo=repo, pr_number=num, bumped_package=pkg,
                     is_go=bool(facts.get("is_go")),
                     advisories=[tuple(advs)] if advs else [],
                     reachability=reach, exposure_class=exposure_for(em, repo, facts.get("manifest_path") or ""),
                     reach_source=source,
                     ecosystem=facts.get("ecosystem", ""),
                     import_name=facts.get("import_name", ""),
                     version=facts.get("version", ""),
                     malicious=bool(facts.get("malicious")),
                     suspected_malicious=bool(facts.get("suspected_malicious")),
                     malware_hints=list(facts.get("malware_hints") or []),
                     vuln_symbols=list(facts.get("vuln_symbols") or []),
                     advisory_summary=facts.get("advisory_summary", ""))

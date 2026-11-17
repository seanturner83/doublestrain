"""Spec carry-over: reuse a trigger spec across versions of the vulnerable package (docs/spec-carry.md).

A spec is written per (advisory, package VERSION, route package versions), so unrelated apps
pinning different versions each pay for their own (1.58 rows per spec over the 121 real apps;
16.2 if keyed by advisory + package). A spec makes presence claims ("entry E reaches the
vulnerable code via these lines") and absence claims ("these are the only entries",
not_triggerable, a parent "doesn't reach"). Absence claims can't be re-checked by quoting, so a
spec is carried to another version only when the vulnerable package's REGION is byte-identical
in both versions' verified source:

- every file the spec cites in that package (its triggers' and parents' verified steps);
- every file in the package that names a vulnerable symbol or a trigger's entry-point token
  (a new file naming one, in either version, means a different region: no carry);
- the package's entry map (npm main/exports/..., Composer autoload, Cargo [lib]/[features],
  Python package __init__ files, a gem's top-level lib/*.rb).

A trigger in another package carries only if that exact package@version is in the new app's
sources. Parent entries carry only for parents at the same version; the rest are dropped and
`split._complete_parents` asks about them (the connect guard needs every route package covered).
Dropping a parent is safe; dropping a trigger never happens (no carry instead).

Off by default: SSVC_SPEC_CARRY=1. SSVC_SPEC_CARRY_EVAL=<dir> is the measurement mode: carried
specs go to <dir> and are used even where the row's own spec exists (never written over it), so
a run scores carried specs against the blind labels; each decision is logged to
<dir>/decisions.jsonl.
"""
from __future__ import annotations

import copy
import glob
import hashlib
import json
import os
import re
import threading
import time
import tomllib
from pathlib import Path

CARRY_ECOSYSTEMS = ("npm", "pypi", "cargo", "composer", "rubygems")
_PREFIX = {"npm": "", "pypi": "pypi+", "cargo": "crates+", "composer": "composer+", "rubygems": "rubygems+"}
_MAX_FILE = 2 * 2**20
_STOP = {"new", "await", "async", "function", "return", "typeof", "require", "import", "this", "module",
         "exports", "default", "const", "let", "var", "then", "call", "apply", "bind", "self", "def", "class",
         "end", "nil", "null", "true", "false", "none", "None", "the", "and", "for", "with"}
_LOCK = threading.Lock()
_INDEX: dict = {"mtime": None, "rows": []}


def carry_on() -> bool:
    return os.environ.get("SSVC_SPEC_CARRY", "0") not in ("0", "false", "no", "") or bool(eval_dir())


def eval_dir() -> Path | None:
    d = os.environ.get("SSVC_SPEC_CARRY_EVAL", "")
    return Path(d).expanduser() if d else None


# --- the index: key fields of every spec, written when a spec is built or read -------------

def _index_path(cache: Path) -> Path:
    return cache / "index.jsonl"


def _adv_hash(text: str) -> str:
    return hashlib.sha256((text or "").encode()).hexdigest()[:16]


def index_spec(cache: Path, key: str, sid: str, model: str, q, sources) -> None:
    """Record a spec's key fields once (the cache file name is a hash of them)."""
    rows = _rows(cache)
    if any(r.get("key") == key for r in rows):
        return
    row = {"key": key, "sid": sid, "model": model, "eco": q.ecosystem, "cve": q.cve, "dep": q.dependency,
           "ver": q.version, "adv": _adv_hash(q.advisory), "syms": list(q.vuln_symbols),
           "sources": sorted(s for s, _ in sources), "at": int(time.time())}
    with _LOCK:
        cache.mkdir(parents=True, exist_ok=True)
        stale = _INDEX["mtime"] != (_index_path(cache).stat().st_mtime if _index_path(cache).exists() else None)
        with open(_index_path(cache), "a") as fh:
            fh.write(json.dumps(row) + "\n")
        if not stale:                      # our copy was current: keep it so, without re-reading
            _INDEX["rows"].append(row)
            _INDEX["mtime"] = _index_path(cache).stat().st_mtime


def _rows(cache: Path) -> list[dict]:
    p = _index_path(cache)
    try:
        m = p.stat().st_mtime
    except OSError:
        return _INDEX["rows"]
    with _LOCK:
        if _INDEX["mtime"] != m:
            rows = []
            for ln in p.read_text().splitlines():
                try:
                    rows.append(json.loads(ln))
                except ValueError:
                    continue
            _INDEX.update(mtime=m, rows=rows)
        return _INDEX["rows"]


# --- regions -------------------------------------------------------------------------------

def cached_dir(ecosystem: str, name: str, version: str) -> Path | None:
    """name@version's verified source, as pkgsrc cached it when some app's lock pinned it."""
    from .. import pkgsrc
    if ecosystem not in _PREFIX:
        return None
    if ecosystem == "pypi":
        from ..pylock import normalize
        name = normalize(name)
    stem = f"{_PREFIX[ecosystem]}{name.replace('/', '+')}@{version}-"
    for d in sorted(pkgsrc.cache_root().glob(glob.escape(stem) + "*")):
        if d.is_dir() and d.with_name(d.name + ".json").is_file():
            return d
    return None


def _tokens(vuln_symbols, entry_tokens) -> list[str]:
    out = set()
    for s in list(vuln_symbols) + list(entry_tokens):
        for t in re.findall(r"[A-Za-z_$][\w$]{2,}", str(s)):
            if t not in _STOP:
                out.add(t)
    return sorted(out)


def _norm(data: bytes) -> bytes:
    return data.replace(b"\r\n", b"\n")


def _entry_map(root: Path, ecosystem: str) -> str:
    """A hash of what decides the package's public surface (not its version string)."""
    parts = []
    try:
        if ecosystem == "npm" and (root / "package.json").is_file():
            pj = json.loads((root / "package.json").read_text(errors="replace"))
            parts.append(json.dumps({k: pj.get(k) for k in ("main", "module", "exports", "browser", "bin", "type")},
                                    sort_keys=True))
        elif ecosystem == "composer" and (root / "composer.json").is_file():
            cj = json.loads((root / "composer.json").read_text(errors="replace"))
            parts.append(json.dumps(cj.get("autoload"), sort_keys=True))
        elif ecosystem == "cargo" and (root / "Cargo.toml").is_file():
            ct = tomllib.loads((root / "Cargo.toml").read_text(errors="replace"))
            parts.append(json.dumps({k: ct.get(k) for k in ("lib", "features")}, sort_keys=True, default=str))
        elif ecosystem == "pypi":
            for f in sorted(root.rglob("__init__.py")):
                if len(f.relative_to(root).parts) <= 3:
                    parts.append(f"{f.relative_to(root)}:{hashlib.sha256(_norm(f.read_bytes())).hexdigest()}")
        elif ecosystem == "rubygems":
            for f in sorted((root / "lib").glob("*.rb")) if (root / "lib").is_dir() else []:
                parts.append(f"{f.name}:{hashlib.sha256(_norm(f.read_bytes())).hexdigest()}")
    except (OSError, ValueError, tomllib.TOMLDecodeError):
        parts.append("unreadable")
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()


def region(root: Path, ecosystem: str, tokens: list[str], cited: set[str]) -> dict[str, str]:
    """{relative path: sha256} over the cited files and every file naming a token, plus '#entry'."""
    pat = re.compile(r"(?<![\w$])(?:" + "|".join(re.escape(t) for t in tokens) + r")(?![\w$])")
    out = {}
    root = root.resolve()
    for f in sorted(root.rglob("*")):
        if not f.is_file() or f.is_symlink():
            continue
        rel = str(f.relative_to(root))
        try:
            if f.stat().st_size > _MAX_FILE:
                if rel in cited:
                    out[rel] = "too-large"
                continue
            data = f.read_bytes()
        except OSError:
            continue
        if rel in cited or pat.search(data.decode("utf-8", "replace")):
            out[rel] = hashlib.sha256(_norm(data)).hexdigest()
    for rel in cited - set(out):
        out[rel] = "missing"
    out["#entry"] = _entry_map(root, ecosystem)
    return out


def _cited(spec: dict, prefix: str) -> set[str]:
    out = set()
    for t in list(spec.get("triggers") or []) + list(spec.get("parents") or []):
        for v in t.get("verified") or []:
            if str(v).startswith(prefix + "/"):
                out.add(str(v)[len(prefix) + 1:].rsplit(":", 1)[0])
    return out


def _vt(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else x for x in re.split(r"[.\-+]", v or ""))


def _distance(a: str, b: str) -> tuple:
    """Nearest version first: same major.minor, then the smallest patch gap."""
    va, vb = _vt(a), _vt(b)
    pa = va[2] if len(va) > 2 and isinstance(va[2], int) else 0
    pb = vb[2] if len(vb) > 2 and isinstance(vb[2], int) else 0
    return (va[:2] != vb[:2], abs(pa - pb))


# --- the carry ------------------------------------------------------------------------------

def carry(cache: Path, q, sources, model: str, sid: str, own_key: str) -> tuple[dict | None, dict]:
    """(a carried spec, the decision record). The spec is None when nothing carries."""
    from .split import _entry_tokens
    rec = {"cve": q.cve, "dep": q.dependency, "ver": q.version, "eco": q.ecosystem, "carried": False}
    if q.ecosystem not in CARRY_ECOSYSTEMS:
        return None, {**rec, "why": "ecosystem not covered"}
    by_name = {s.rsplit("@", 1)[0]: s for s, _ in sources}
    mine = next((d for s, d in sources if s.rsplit("@", 1)[0] == q.dependency), None)
    if mine is None:
        return None, {**rec, "why": "no verified source for the package"}
    adv = _adv_hash(q.advisory)
    donors = [r for r in _rows(cache) if r.get("key") != own_key and r.get("sid") == sid and r.get("model") == model
              and r.get("eco") == q.ecosystem and r.get("cve") == q.cve and r.get("dep") == q.dependency
              and r.get("adv") == adv and r.get("syms") == list(q.vuln_symbols) and r.get("ver") != q.version]
    if not donors:
        return None, {**rec, "why": "no donor"}
    donors.sort(key=lambda r: _distance(r["ver"], q.version))
    reasons = []
    for r in donors[:6]:
        try:
            spec = json.loads((cache / f"{r['key']}.json").read_text())
        except (OSError, ValueError):
            continue
        dver = r["ver"]
        old, new = f"{q.dependency}@{dver}", f"{q.dependency}@{q.version}"
        bad = [t.get("package") for t in spec.get("triggers") or []
               if str(t.get("package", "")).rsplit("@", 1)[0] != q.dependency
               and by_name.get(str(t.get("package", "")).rsplit("@", 1)[0]) != t.get("package")]
        if bad:
            reasons.append(f"{dver}: trigger in {bad[0]} not in this app at that version")
            continue
        theirs = cached_dir(q.ecosystem, q.dependency, dver)
        if theirs is None:
            reasons.append(f"{dver}: donor source not cached")
            continue
        toks = _tokens(q.vuln_symbols, _entry_tokens([t for t in spec.get("triggers") or []]))
        if not toks:
            reasons.append(f"{dver}: no symbols to bound the region")
            continue
        cited = _cited(spec, old)
        ra, rb = region(theirs, q.ecosystem, toks, cited), region(Path(mine), q.ecosystem, toks, cited)
        if ra != rb:
            diff = sorted(set(ra) ^ set(rb)) or sorted(k for k in ra if ra[k] != rb.get(k))
            reasons.append(f"{dver}: region differs ({diff[0] if diff else '?'})")
            continue
        donor_versions = {p.rsplit("@", 1)[0]: p for p in spec.get("packages") or []}
        out = copy.deepcopy(spec)

        def swap(s: str) -> str:
            return new + s[len(old):] if s == old or s.startswith(old + "/") else s
        for t in out.get("triggers") or []:
            t["package"] = swap(str(t.get("package", "")))
            t["verified"] = [swap(str(v)) for v in t.get("verified") or []]
        kept = []
        for p in out.get("parents") or []:
            name = p.get("package", "")
            if by_name.get(name) and by_name.get(name) == donor_versions.get(name):
                p["verified"] = [swap(str(v)) for v in p.get("verified") or []]
                kept.append(p)
        out["parents"] = kept
        out["packages"] = sorted(by_name.values())
        out.pop("parents_checked", None)
        out["carried_from"] = {"version": dver, "key": r["key"], "region_files": len(ra) - 1,
                               "region": hashlib.sha256(json.dumps(ra, sort_keys=True).encode()).hexdigest()[:16],
                               "parents_kept": len(kept), "parents_dropped": len(spec.get("parents") or []) - len(kept)}
        return out, {**rec, "carried": True, "from": dver, "region_files": len(ra) - 1}
    return None, {**rec, "why": "; ".join(reasons[:3]) or "no usable donor"}


def log_decision(rec: dict) -> None:
    d = eval_dir()
    if d is None:
        return
    with _LOCK:
        d.mkdir(parents=True, exist_ok=True)
        with open(d / "decisions.jsonl", "a") as fh:
            fh.write(json.dumps(rec) + "\n")


def backfill(cases_root: Path, models=("sonnet", "opus"), only=None, log=print) -> dict:
    """Index specs written before the index existed: rebuild each case row's query exactly as
    a run does (harness.run.judge_row -> reach.query_for -> pkgsrc.for_query), compute the spec
    key for each model, and index the specs that exist. Reads cached verified source only as
    the run would; no model calls."""
    from .. import pkgsrc
    from ..harness.run import _repo_path, load_cases
    from ..reach import query_for
    from ..ssvc import _coherent_cves
    from ..sweep import ExposureMap, candidate_from_record
    from .split import ECOSYSTEMS, _maven_sources, _spec_cache, _spec_key, spec_system
    cache = _spec_cache()
    seen = {r.get("key") for r in _rows(cache)}
    stats = {"rows": 0, "indexed": 0, "already": 0, "no_spec": 0, "skipped": 0}
    for case_dir, case in load_cases(Path(cases_root), only):
        repo = _repo_path(case_dir, case)
        for rec in case.get("candidates") or []:
            stats["rows"] += 1
            short = rec["pr"].split("#")[0].split("/")[-1]
            em = ExposureMap({short: case["exposure"]}) if case.get("exposure") else None
            c = candidate_from_record(rec, em, use_sweep_reachability=False)
            cves = _coherent_cves(c)
            q = query_for(c, repo, cves[0] if cves else "")
            if q.ecosystem not in ECOSYSTEMS or q.ecosystem not in CARRY_ECOSYSTEMS:
                stats["skipped"] += 1
                continue
            try:
                sources, _ = pkgsrc.for_query(q.repo_path, q.dependency, q.version, ecosystem=q.ecosystem,
                                              **_maven_sources(q))
            except Exception:  # noqa: BLE001 — a row we can't rebuild is just not indexed
                stats["skipped"] += 1
                continue
            _system, sid = spec_system(q.ecosystem)
            hit = False
            for m in models:
                key = _spec_key(q, sources, m)
                if key in seen:
                    stats["already"] += 1; hit = True
                elif (cache / f"{key}.json").is_file():
                    index_spec(cache, key, sid, m, q, sources); seen.add(key); stats["indexed"] += 1; hit = True
            stats["no_spec"] += not hit
        log(f"{case_dir.name}: {stats}")
    return stats

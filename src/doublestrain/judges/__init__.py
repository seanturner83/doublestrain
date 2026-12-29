"""Reachability judges: null / jev / local / claude / cascade, plus a disk cache.

`get_judge("cascade")` = Jev first (System-1, cheap), escalating to claude-code
(System-2) only when Jev's verdict is below its acceptance floor. Spec syntax:
"null", "jev", "local", "claude", "govulncheck" (Go call graph; no claim for other ecosystems),
"jelly" (npm packages the app can load; needs SSVC_PKGSRC),
"pyimports" (Python distributions the app can import; needs SSVC_PKGSRC),
"cargofeat" (crates compiled into the deployed Rust binary; needs SSVC_PKGSRC),
"cascade" (== "cascade:jev,claude"), or "cascade:a,b,..."
(e.g. "cascade:jev,local,claude" puts local inference between Jev and claude-code).
Any other name is an OpenAI-compatible endpoint configured by SSVC_<NAME>_BASE_URL etc.
(`local.py`), e.g. "cascade:jev,local,workstation,claude".
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from pathlib import Path

from .. import approots
from .._locks import keylock
from .base import Judge, JudgeResult, ReachQuery, Verdict, accept, needs_corroboration, policy, role
from .cargofeat import CargoFeatJudge
from .claude_code import ClaudeBareJudge, ClaudeCodeJudge
from .govulncheck import GovulncheckJudge
from .jelly import JellyJudge
from .pyimports import PyImportsJudge
from .jev import JevJudge
from .local import LocalJudge, OpenAIJudge, configured
from .shape import ShapeJudge
from .split import SplitJudge
from .usage import copies_note

__all__ = ["Judge", "JudgeResult", "ReachQuery", "Verdict", "accept", "get_judge",
           "NullJudge", "JevJudge", "GovulncheckJudge", "JellyJudge", "PyImportsJudge", "LocalJudge", "OpenAIJudge", "SplitJudge", "ShapeJudge", "ClaudeCodeJudge", "CascadeJudge", "CachedJudge"]


class NullJudge:
    """No reachability judgement — the pre-judge behaviour (non-Go stays UNAVAILABLE)."""
    name = "null"

    def fingerprint(self) -> str:
        return "null"

    def app_code_destination(self) -> str:
        return "none"

    def judge(self, q: ReachQuery) -> JudgeResult | None:
        return None


def escalate_disagreement_on() -> bool:
    return os.environ.get("SSVC_ESCALATE_DISAGREEMENT", "1") not in ("0", "false", "no", "")


def corroborate_on() -> bool:
    return os.environ.get("SSVC_CORROBORATE", "1") not in ("0", "false", "no", "")


def pair_over_reachable_on() -> bool:
    return os.environ.get("SSVC_PAIR_OVER_REACHABLE", "1") not in ("0", "false", "no", "")


def bare_unchecked_on() -> bool:
    return os.environ.get("SSVC_BARE_UNCHECKED", "0") not in ("0", "false", "no", "")


# claudebare reads no dependency source: when its rationale says it left a path unchecked (a
# library or framework that may call the vulnerable code), its not_reachable is a guess about
# that path. Rt-cascade rerun (2026-11-21, 2,186 labelled claudebare not_reachables): with such an
# admission 504 right / 10 wrong, without 1,668 / 4.
_UNCHECKED = re.compile(
    r"(?:did ?n[o']t|did not|could not|couldn't|not) (?:check|verif|inspect|confirm|examine)|not checked"
    r"|unverified|not verified|residual risk|no vendor|(?:can't|cannot) (?:check|verify|see)", re.I)


def admits_unchecked(r: JudgeResult) -> bool:
    return role(r.source) == "claudebare" and bool(_UNCHECKED.search(r.rationale or ""))


def skip_idle_second_read_on() -> bool:
    return os.environ.get("SSVC_SKIP_IDLE_SECOND_READ", "1") not in ("0", "false", "no", "")


def idle_second_read(tier_name: str, ecosystem: str, earlier: list[str], held=()) -> bool:
    """Would asking this tier change nothing? In an ecosystem where an earlier tier's
    not_reachable settles only as a pair (floors.toml `corroborate_ecosystems`), the pair's
    second read matters only when that not_reachable is waiting for it. With none waiting,
    its not_reachable can't settle (the ecosystem is held for it alone), and its reachable
    grades the same as no answer (unresolved grades as reachable; Go is never a pair
    ecosystem). Measured on the shipped scans: Claude was asked on every row (OSM 95 of 95).
    A `second_read_only` role (claudebare) is idle whenever nothing it can confirm is waiting,
    in every ecosystem and with the toggle off: its not_reachable never settles alone."""
    if any(role(tier_name) in policy(h)["corroborate_by"] for h in held):
        return False                       # a not_reachable is waiting that this tier can confirm
    from .base import _FLOORS_FILE, _table
    from .usage import corroborated_for, nr_held
    roles, _ = _table(os.environ.get("SSVC_FLOORS_FILE") or str(_FLOORS_FILE))
    me = role(tier_name)
    if (roles.get(me) or {}).get("second_read_only"):
        return True
    if not skip_idle_second_read_on() or ecosystem == "go":
        return False
    pairs = [r for r in earlier if ecosystem in corroborated_for(r) and me in ((roles.get(r) or {}).get("corroborate_by") or ())]
    return bool(pairs) and nr_held(ecosystem, me)


def _strip(r: JudgeResult, note: str = "") -> dict:
    d = {k: v for k, v in r.to_dict().items() if k != "trail"}
    if note:
        d["note"] = note
    return d


class CascadeJudge:
    """Try each tier in order; return the first ACCEPTED verdict, carrying the earlier
    tiers' rejected verdicts in `trail`. If no tier is accepted, return the last
    verdict seen (it won't pass `accept`, so the grader keeps UNAVAILABLE).

    Two toggles (both on by default since 2026-10-18; "0" turns one off) hold back a
    not_reachable that the floors alone would accept, sending
    the row on to later tiers; a held not_reachable is never returned, so a row that
    nothing settles stays unresolved:

    - SSVC_ESCALATE_DISAGREEMENT: one that contradicts an earlier tier's reachable,
      while a later tier remains (the last tier's verdict is accepted as usual). It sends
      most of split's not_reachable rows on to shape (claude quota).
    - SSVC_CORROBORATE: one from a model floors.toml marks `corroborate` settles only
      when a later tier in its `corroborate_by` roles also accepts not_reachable. A
      reachable from a later tier settles as usual; no second read = unresolved.

    SSVC_PAIR_OVER_REACHABLE (on by default since 2026-11-18; py10 lead): an escalated not_reachable
    that needs a second read is still held for it, and when its pair confirms, the pair settles
    over the earlier reachable. Without it, a whole-file workstation reachable leaves split's
    not_reachable with nothing waiting, so a second_read_only tier (claudebare) is never asked.
    Dev sets (runs/pairs_dev.sh): py9 330 / 0 -> 410 / 0, five earlier held-out sets 688 / 0 -> 998 / 2.

    SSVC_BARE_UNCHECKED (off by default until measured): a claudebare not_reachable whose rationale
    says it left a path unchecked (`admits_unchecked`) is not counted as the second read; the row
    goes on to the claude tier."""

    def __init__(self, tiers):
        self.tiers = list(tiers)
        self.name = "cascade:" + ",".join(t.name for t in self.tiers)

    def fingerprint(self) -> str:
        return ("cascade[" + ",".join(getattr(t, "fingerprint", lambda t=t: t.name)() for t in self.tiers) + "]"
                + ("@disagree" if escalate_disagreement_on() else "")
                + ("@corroborate" if corroborate_on() else "")
                + ("@pairs" if pair_over_reachable_on() else "")
                + ("@bareunchecked" if bare_unchecked_on() else ""))

    def judge(self, q: ReachQuery) -> JudgeResult | None:
        trail, last = [], None
        held: list[JudgeResult] = []          # not_reachables waiting for their second read
        for i, t in enumerate(self.tiers):
            if idle_second_read(t.name, q.ecosystem, [role(x.name) for x in self.tiers[:i]], held):
                trail.append({"source": t.name, "verdict": None,
                              "note": "skipped: a pair's second read with no not_reachable to corroborate"})
                continue
            r = t.judge(q)
            if r is None:
                trail.append({"source": t.name, "verdict": None, "note": "unavailable"})
                continue
            nr = accept(r, q.ecosystem) and r.verdict == Verdict.NOT_REACHABLE
            if (nr and escalate_disagreement_on() and i < len(self.tiers) - 1
                    and any(e.get("verdict") == Verdict.REACHABLE.value for e in trail)
                    and not (pair_over_reachable_on() and corroborate_on()
                             and (held or needs_corroboration(r, q.ecosystem)))):
                trail.append(_strip(r, "not_reachable escalated: an earlier tier said reachable"))
                continue        # never `last`: a returned last must not pass accept()
            if nr and held and bare_unchecked_on() and admits_unchecked(r):
                # not a second read: the claude tier, which has the dependency source, still can be
                trail.append(_strip(r, "not_reachable not counted as a second read: says it left a path unchecked"))
                continue
            if nr and held:
                # a second read that itself needs one counts only if each lists the other
                # (jelly and an endpoint model: a static analysis and a model fail differently)
                ok = [h for h in held if role(r.source) in policy(h)["corroborate_by"] and (
                    not needs_corroboration(r, q.ecosystem) or role(h.source) in policy(r)["corroborate_by"])]
                if ok:
                    r.trail = trail + r.trail
                    r.corroborates = ",".join(h.source for h in ok)
                    r.rationale = (f"corroborates {', '.join(h.source for h in ok)}"
                                   f"{' (' + ok[0].model + ')' if ok[0].model else ''}; " + r.rationale)[:1200]
                    return r
                if not (corroborate_on() and needs_corroboration(r, q.ecosystem)):
                    trail.append(_strip(r, f"not_reachable held: not a second read for {held[0].source}"))
                    continue
            if nr and corroborate_on() and needs_corroboration(r, q.ecosystem):
                held.append(r)
                trail.append(_strip(r, f"not_reachable held: {r.model or r.source} needs a second read "
                                       f"({', '.join(policy(r)['corroborate_by']) or 'none allowed'})"))
                continue
            if accept(r, q.ecosystem):
                r.trail = trail + r.trail
                return r
            trail.append(_strip(r))
            last, last_at = r, len(trail) - 1
        if last is not None:
            last.trail = trail[:last_at] + trail[last_at + 1:]   # everything but its own entry
        if last is None and held:
            # every answer was a held not_reachable: report it, below any floor
            last = JudgeResult(Verdict.UNSURE, 0.0, held[0].source, model=held[0].model, trail=trail,
                               rationale="not_reachable not corroborated: no later tier agreed")
        return last


class CachedJudge:
    """Disk cache keyed on (judge fingerprint, query). Re-runs of the harness don't
    re-spend Jev calls or claude quota. Only real answers are cached (None is not)."""

    def __init__(self, inner, cache_dir: str | None = None):
        self.inner = inner
        self.name = inner.name
        self.dir = Path(cache_dir or os.environ.get(
            "SSVC_JUDGE_CACHE", "~/.cache/ssvc-triage/judge")).expanduser()

    def fingerprint(self) -> str:
        return self.inner.fingerprint()

    def _path(self, q: ReachQuery) -> Path:
        # a judge that picks its model per row (claude: opus for pypi) keys on that model
        fp = getattr(self.inner, "fingerprint_for", lambda q: self.fingerprint())(q)
        fp = fp.replace("/", "_").replace(":", "_")
        # a judge whose prompt differs by ecosystem keys those answers on it too
        salt = getattr(self.inner, "query_salt", lambda q: "")(q)
        if "@prepass" in fp:
            # tiers that read the usage pre-pass: a row whose package has several installed
            # versions now gets a copies note (usage.copies_note), so only those rows are asked
            # again; the others' prompts are unchanged and keep their answers
            note = copies_note(q.repo_path, q.ecosystem, q.dependency, q.version)
            salt += "-c" + hashlib.sha256(note.encode()).hexdigest()[:8] if note else ""
            # and a pypi row whose package is imported by a distribution the lock doesn't show
            # as its parent gets an importers note (pyimports.importers_note): re-keyed the same way
            if q.ecosystem == "pypi":
                from .pyimports import importers_note
                imp = importers_note(q.repo_path, q.ecosystem, q.dependency, q.version)
                salt += "-i" + hashlib.sha256(imp.encode()).hexdigest()[:8] if imp else ""
                # and one whose advisory functions are called from installed code (pycallers)
                from .pycallers import callers_note
                cal = callers_note(q.repo_path, q.ecosystem, q.dependency, q.version, q.vuln_symbols)
                salt += "-k" + hashlib.sha256(cal.encode()).hexdigest()[:8] if cal else ""
                # and one whose package is called by libraries the app uses (dependents_note)
                from .pyimports import dependents_note
                dpn = dependents_note(q.repo_path, q.ecosystem, q.dependency, q.version, q.vuln_symbols)
                salt += "-d" + hashlib.sha256(dpn.encode()).hexdigest()[:8] if dpn else ""
                # and one whose advisory names a crypto algorithm: where keys and certificates are loaded (cryptoalgs)
                from .cryptoalgs import key_sites_note
                ks = key_sites_note(q.repo_path, q.ecosystem, q.dependency, q.version, q.advisory, q.vuln_symbols)
                salt += "-a" + hashlib.sha256(ks.encode()).hexdigest()[:8] if ks else ""
            if q.ecosystem == "maven":
                # and a maven row whose advisory code is called from the release's bytecode (jvmcallers)
                from ..jvmcallers import callers_note as jvm_callers
                cal = jvm_callers(q.repo_path, q.ecosystem, q.dependency, q.version, q.vuln_symbols)
                salt += "-j" + hashlib.sha256(cal.encode()).hexdigest()[:8] if cal else ""
            if q.ecosystem == "composer":
                # and a guzzle row in an app with Laravel's Http client (phpclients: its cookie jar)
                from .phpclients import http_client_note
                fw = http_client_note(q.repo_path, q.ecosystem, q.dependency, q.version)
                salt += "-l" + hashlib.sha256(fw.encode()).hexdigest()[:8] if fw else ""
            if q.ecosystem == "rubygems":
                # and a rexml row whose tree parser a production gem reaches (rubyclients: ruby-oembed)
                from .rubyclients import rexml_bridge_note
                rx = rexml_bridge_note(q.repo_path, q.ecosystem, q.dependency, q.advisory, q.version)
                salt += "-r" + hashlib.sha256(rx.encode()).hexdigest()[:8] if rx else ""
            # and a row whose package is callable from templates rendered from non-literal source
            # (templates: an app's user Jinja templates reach Django's filters)
            from .templates import template_exposure_note
            tpl = template_exposure_note(q.repo_path, q.ecosystem, q.dependency, q.advisory, q.version, q.import_name)
            salt += "-t" + hashlib.sha256(tpl.encode()).hexdigest()[:8] if tpl else ""
        # an app whose Dockerfile installs local projects from outside its root (approots:
        # Baserow's premium/) is searched and read with them: only those apps' rows are asked again
        if extra := approots.extra_roots(q.repo_path):
            rels = [os.path.relpath(d, Path(q.repo_path).expanduser().resolve()) for d in extra]
            salt += "-x" + hashlib.sha256("\0".join(rels).encode()).hexdigest()[:8]
        if getattr(self.inner, "devserver_notes", False):
            # a dev-server tool's server-mode advisory gets the entry-point note
            # (devserver.devserver_note): only those rows are asked again
            from .devserver import devserver_note
            dev = devserver_note(q.repo_path, q.ecosystem, q.dependency, q.advisory)
            salt += "-d" + hashlib.sha256(dev.encode()).hexdigest()[:8] if dev else ""
        return self.dir / fp / f"{q.key()}{salt}.json"

    def judge(self, q: ReachQuery) -> JudgeResult | None:
        p = self._path(q)
        with keylock(("judge-cache", str(p))):     # two rows asking the same question: ask once
            return self._judge(q, p)

    def _judge(self, q: ReachQuery, p: Path) -> JudgeResult | None:
        if p.exists():
            try:
                r = JudgeResult.from_dict(json.loads(p.read_text()))
                r.cached = True
                if not r.model and (am := getattr(self.inner, "answer_model", None)):
                    r.model = am()      # older entries: the model is in this cache key
                if rc := getattr(self.inner, "recheck", None):
                    r = rc(q, r)        # a guard that got stricter since this answer was cached
                return r
            except (ValueError, TypeError, KeyError):
                pass
        r = self.inner.judge(q)
        if r is not None:
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_name(p.name + f".{os.getpid()}.{threading.get_ident()}.tmp")
            tmp.write_text(json.dumps(r.to_dict(), indent=1))
            os.replace(tmp, p)
        return r


# --egress: where first-party (app) source may go. Tiers declare app_code_destination().
EGRESS_MODES = {"any": {"none", "machine", "network", "shape", "offsite"},
                "shape": {"none", "machine", "network", "shape"},     # derived call shapes may leave
                "network": {"none", "machine", "network"},
                "machine": {"none", "machine"}}


def egress_mode() -> str:
    m = os.environ.get("SSVC_APP_CODE_EGRESS", "any").strip() or "any"
    if m not in EGRESS_MODES:
        raise ValueError(f"SSVC_APP_CODE_EGRESS must be one of {sorted(EGRESS_MODES)}, not {m!r}")
    return m


def check_egress_policy(judge, mode: str | None = None) -> None:
    """Raise ValueError naming every tier that would send app code beyond `mode`."""
    mode = mode or egress_mode()
    bad = [f"{t.name} (app code -> {t.app_code_destination()})" for t in tiers(judge)
           if t.app_code_destination() not in EGRESS_MODES[mode]]
    if bad:
        raise ValueError(f"--egress {mode} forbids: {', '.join(bad)}. In this mode use local/LAN "
                         "endpoint tiers, `split` with an endpoint matcher (claude sees dependency source only; "
                         "`split:claude` sends the app to Anthropic) and, under "
                         "--egress shape, `shape` (claude also sees abstracted call shapes).")


def get_judge(spec: str, *, cache: bool = True, egress: str | None = None):
    j = _build(spec, cache=cache)
    check_egress_policy(j, egress)
    return j


def _build(spec: str, *, cache: bool = True):
    spec = (spec or "null").strip()
    if spec == "null":
        return NullJudge()
    if spec == "split" or spec.startswith("split:"):
        j = SplitJudge(spec.split(":", 1)[1] if ":" in spec else None)     # no matcher named: SSVC_SPLIT_MATCHER, else local
    elif spec == "shape":
        j = ShapeJudge()
    elif spec == "jev":
        j = JevJudge()
    elif spec == "govulncheck":
        j = GovulncheckJudge()
    elif spec == "jelly":
        j = JellyJudge()
    elif spec == "pyimports":
        j = PyImportsJudge()
    elif spec == "cargofeat":
        j = CargoFeatJudge()
    elif spec == "local":
        j = LocalJudge()
    elif spec == "claude":
        j = ClaudeCodeJudge()
    elif spec == "claudebare":
        j = ClaudeBareJudge()
    elif spec.startswith("cascade"):
        names = spec.split(":", 1)[1].split(",") if ":" in spec else ["jev", "claude"]
        # cache each tier separately, so a cascade reuses single-judge runs' answers
        return CascadeJudge([_build(n.strip(), cache=cache) for n in names])
    elif configured(spec):
        j = OpenAIJudge(spec)
    else:
        raise ValueError(f"unknown judge spec {spec!r} (null|jev|local|claude|claudebare|govulncheck|jelly|pyimports|cargofeat|split[:endpoint|:claude]|shape|<endpoint>|cascade[:a,b]; "
                         "an endpoint tier needs SSVC_<NAME>_BASE_URL)")
    return CachedJudge(j) if cache else j


def tiers(judge) -> list:
    """The leaf judges, in cascade order (cache wrappers removed)."""
    if isinstance(judge, CascadeJudge):
        return [leaf for t in judge.tiers for leaf in tiers(t)]
    return [judge.inner if isinstance(judge, CachedJudge) else judge]


def preflight(judge) -> tuple[list[str], list[str]]:
    """Probe every tier before a run. Returns (report lines, names of tiers that are down).
    A down tier isn't fatal (its questions escalate, and cached answers still serve), but
    it changes cost and coverage, so the CLIs print it and can refuse (--require-tiers)."""
    ts = tiers(judge)
    lines, down = [], []
    for i, t in enumerate(ts):
        probe = getattr(t, "probe", None)
        ok, detail = probe() if probe else (True, "")
        if not ok:
            down.append(t.name)
            nxt = ts[i + 1].name if i + 1 < len(ts) else None
            detail += (f" -> its questions escalate to {nxt}" if nxt
                       else " -> unresolved advisories stay unresolved (grade like reachable)")
        lines.append(f"  {'ok  ' if ok else 'DOWN'} {t.name}: {detail}")
    return lines, down

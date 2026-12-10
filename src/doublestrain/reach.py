"""Fill a Candidate's reachability axis from a judge — facts in, never the decision.

Precedence: a deterministic signal (govulncheck, or the sweep's own verdict) is never
overridden by a model. A judge only fills UNAVAILABLE / UNSCANNED, and only with a
verdict that clears its asymmetric acceptance floor (`judges.accept`).
"""
from __future__ import annotations

import dataclasses
import re

from . import accounting, advisory_notes
from .judges import JudgeResult, ReachQuery, Verdict, accept, cryptoalgs
from .judges.base import needs_corroboration, policy, role
from .judges.usage import nr_held
from .ssvc import Candidate, Reachability

_FILLABLE = (Reachability.UNAVAILABLE, Reachability.UNSCANNED)


def query_for(c: Candidate, repo_path: str, cve: str) -> ReachQuery:
    """The judges' question for a candidate. Known gaps in the advisory's own text
    (`advisory_notes`, widening only) are added to its summary, so every tier reads
    them; only rows with a note get a new cache key. An advisory about a cryptographic
    algorithm also gets the routes by which one is chosen (`cryptoalgs.reasoning_note`)."""
    eco = c.ecosystem or ("go" if c.is_go else "")
    ids = [i for aliases, _affected in c.advisories for i in aliases] + [cve]
    notes = advisory_notes.notes_for(ids, c.bumped_package, eco, c.version)
    return ReachQuery(repo_path=repo_path, ecosystem=eco,
                      dependency=c.bumped_package, cve=cve,
                      vuln_symbols=tuple(c.vuln_symbols),
                      advisory=advisory_notes.annotate(c.advisory_summary, notes)
                      + cryptoalgs.reasoning_note(c.advisory_summary, c.vuln_symbols),
                      import_name=c.import_name, version=c.version)


# A Java deserialization gadget: the advisory's code is a library class's own readObject /
# readResolve / readExternal, which the JDK's deserializer calls by class name from whatever
# stream it is reading (jv3: guava's CompactHashMap behind kafka-ui's JMX-over-RMI client).
# No call graph sees that dispatch, so on maven a not_reachable for one never settles.
_GADGET = re.compile(r"readObject\s*\(|\breadResolve\b|\breadExternal\b|native deserializ"
                     r"|java (?:native |object )?deserializ|\bObjectInputStream\b", re.I)


def deserialization_gadget(c: Candidate) -> bool:
    return bool(_GADGET.search(f"{c.advisory_summary} {' '.join(c.vuln_symbols)}"))


def resolve_reachability(c: Candidate, judge, repo_path: str | None,
                         cve: str = "") -> JudgeResult | None:
    """Ask `judge` about `c` (if its reachability is still open) and apply an accepted
    verdict in place. Returns the judge's raw result (accepted or not) for the audit
    log, or None if the judge wasn't consulted / had no answer."""
    if c.malicious or c.suspected_malicious or c.reachability not in _FILLABLE or not repo_path:
        return None     # malware isn't a reachability question (see ssvc.Candidate.malicious)
    with accounting.tag(cve=cve, package=c.bumped_package):
        r = judge.judge(query_for(c, repo_path, cve))
    eco = c.ecosystem
    if (accept(r, eco) and r.verdict == Verdict.NOT_REACHABLE and r.source != "govulncheck"
            and nr_held(eco, role(r.source))
            and all(nr_held(eco, role(s)) for s in r.corroborates.split(",") if s)):
        return r        # no measured floor for this ecosystem: a tier that skips the guard can't settle it
    if (accept(r, eco) and needs_corroboration(r, eco) and not r.corroborates
            and (not policy(r).get("corroborate") or role(r.source) == "split")):
        # measured on this ecosystem only as a pair (pypi: split, then claude): alone it settles nothing.
        # split with a claude matcher needs its second read everywhere, outside a cascade too
        return r
    if accept(r, eco) and r.verdict == Verdict.NOT_REACHABLE and eco == "maven" and deserialization_gadget(c):
        return r        # a deserialization gadget: dispatched by class name, invisible to the call graph
    if accept(r, eco):
        c.reachability = (Reachability.REACHABLE if r.verdict == Verdict.REACHABLE
                          else Reachability.UNREACHABLE)
        c.reach_source = r.source
        c.reach_confidence = r.confidence
    return r


def resolve_record(c: Candidate, rec: dict, judge, repo_path: str | None) -> tuple[JudgeResult | None, list[dict]]:
    """`resolve_reachability` for a sweep record. A drain record is one package version with
    one entry per Dependabot alert (`facts["alerts"]`), each a different advisory: every
    advisory is judged on its own question, and the package version is not reachable only
    when every one of them settled not reachable. One accepted reachable makes it reachable;
    anything else leaves it open. -> (the result that decided, or the first that left it
    open; one {"alert", "ids", "reachability", "judge"} per advisory when there are several)."""
    from .ssvc import _coherent_cves
    alerts = (rec.get("facts") or {}).get("alerts") or []
    if len(alerts) < 2:
        cves = _coherent_cves(c)
        return resolve_reachability(c, judge, repo_path, cves[0] if cves else ""), []
    if c.malicious or c.suspected_malicious or c.reachability not in _FILLABLE or not repo_path:
        return None, []
    subs, parts = [], []
    for a in alerts:
        sub = dataclasses.replace(c, advisories=[(list(a["ids"]), [c.bumped_package])],
                                  vuln_symbols=list(a.get("vuln_symbols") or []),
                                  advisory_summary=a.get("advisory_summary", ""))
        cves = _coherent_cves(sub)
        r = resolve_reachability(sub, judge, repo_path, cves[0] if cves else "")
        subs.append((sub, r))
        parts.append({"alert": a.get("number"), "ids": list(a["ids"]), "reachability": sub.reachability.value,
                      "judge": r.to_dict() if r else None})
    hit = next(((s, r) for s, r in subs if s.reachability == Reachability.REACHABLE), None)
    if hit:
        c.reachability, c.reach_source, c.reach_confidence = hit[0].reachability, hit[0].reach_source, hit[0].reach_confidence
        return hit[1], parts
    if all(s.reachability == Reachability.UNREACHABLE for s, _ in subs):
        weakest = min(subs, key=lambda t: t[0].reach_confidence if t[0].reach_confidence is not None else 1.0)
        c.reachability = Reachability.UNREACHABLE
        c.reach_source = "+".join(dict.fromkeys(s.reach_source for s, _ in subs if s.reach_source))
        c.reach_confidence = weakest[0].reach_confidence
        return weakest[1], parts
    return next((r for s, r in subs if s.reachability != Reachability.UNREACHABLE), None), parts

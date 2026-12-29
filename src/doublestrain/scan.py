"""doublestrain scan — grade a repo's dependency advisories end to end.

  lockfile -> OSV advisories -> candidates -> reachability judge -> KEV/EPSS -> SSVC tree

Writes runs/scan-<ts>-<name>/{results.jsonl, digest.txt, summary.json}. With
--emit-case DIR it also writes a harness case skeleton (case.json with every candidate
and an empty `expect`) to label by hand and add to the harness.

Network: OSV gets package names + versions; KEV/EPSS get CVE ids; the judge backend
gets what that judge always gets. --offline uses only the caches.
"""
from __future__ import annotations

import argparse
import contextvars
import json
import os
import re
import sys
import time
from collections import Counter
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import accounting
from .feeds import build_enrichment
from .judges import get_judge, preflight
from .judges.claude_code import SPEND
from .judges.local import halted
from .osv import candidates as osv_candidates
from .reach import resolve_record
from .ssvc import _coherent_cves, digest_order, grade
from .sweep import ExposureMap, candidate_from_record


def _row(g, c, rec, j, parts=()) -> dict:
    f = rec["facts"]
    return {**row_extras(rec, parts),
            "pr": rec["pr"], "package": c.bumped_package, "version": f.get("version"),
            "ids": f["advisories"][0], "dev": f.get("dev"), "direct": f.get("direct"),
            "fixed": f.get("fixed"), "severity": f.get("severity"),
            "decision": g.decision.value, "reason": g.reason, "malicious": g.malicious, "suspected_malicious": g.suspected_malicious,
            "malware_hints": list(f.get("malware_hints") or []), "malware_check": f.get("malware_check"),
            "reachability": g.reachability, "reach_source": g.reach_source,
            "reach_confidence": g.reach_confidence, "kev": g.kev, "epss": g.max_epss,
            "epss_percentile": g.max_epss_percentile, "judge": j.to_dict() if j else None,
            "origin": f.get("advisory_origin", "osv")}


def row_extras(rec: dict, parts=()) -> dict:
    """What a drain record adds to its row: where the dependency is (repo, manifest), the
    Dependabot alerts and pull request it came from, and each advisory's own verdict."""
    f = rec["facts"]
    if "alerts" not in f:
        return {}
    return {"repo": f.get("repo"), "manifest_path": f.get("manifest_path"),
            "alerts": [a["number"] for a in f["alerts"]], "alert_urls": [a["url"] for a in f["alerts"]],
            "pr_number": f.get("pr_number"), "pr_url": f.get("pr_url"), "pr_numbers": f.get("pr_numbers") or [],
            "blind": f.get("blind") or None,
            "exposure": f.get("exposure"), "dev_source": f.get("dev_source"),
            **({"advisory_verdicts": list(parts)} if parts else {})}


def digest(rows: list[dict], name: str, prov: dict) -> str:
    by = Counter(r["decision"] for r in rows)
    lines = [f"SSVC scan {name}: {prov['osv']['deps']} deps, {prov['osv']['advisories']} advisories "
             f"on {prov['osv']['vulnerable_packages']} package versions — "
             f"Act {by.get('Act', 0)} · Attend {by.get('Attend', 0)} · Track {by.get('Track', 0)}"]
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
            flags = "".join([" MALWARE" if r.get("malicious") else "", " SUSPECTED-MALWARE" if r.get("suspected_malicious") else "", " KEV" if r["kev"] else "", " dev" if r["dev"] else "",
                             "" if r["direct"] else " transitive"])
            fix = f" fix {','.join(r['fixed'][:2])}" if r["fixed"] else " no fix"
            pv = f"{r['package']}@{r['version']}"
            lines.append(f"  {pv:<28} {r['ids'][0]:<20} {ep:<17} {reach:<34}{flags}{fix}")
    return "\n".join(lines)


def judge_records(records: list[dict], judge, em, repo_of, workers: int = 1) -> list[tuple] | None:
    """Each sweep record as a Candidate with its reachability resolved by `judge` in the
    checkout `repo_of(rec)` names (None: no checkout, so reachability stays unavailable).
    -> [(candidate, record, judge result, per-advisory verdicts)], in record order; None when
    a tier stopped the run (a partial run would read as "nothing reachable" for what it skipped)."""
    def one(rec):
        c = candidate_from_record(rec, em, use_sweep_reachability=False)
        cves = _coherent_cves(c)
        j, parts = resolve_record(c, rec, judge, repo_of(rec))
        return c, cves, j, parts

    out = []
    pool = ThreadPoolExecutor(workers, thread_name_prefix="ssvc-adv") if workers > 1 else None
    done = ((f.result() for f in [pool.submit(contextvars.copy_context().run, one, r) for r in records])
            if pool else map(one, records))
    for i, (rec, (c, cves, j, parts)) in enumerate(zip(records, done), 1):
        if halted():
            break
        print(f"  [{i}/{len(records)}] {c.bumped_package}@{rec['facts']['version']} {cves[0] if cves else '-'}: "
              f"{(j.source + ':' + j.verdict.value + '@' + format(j.confidence, '.2f')) if j else '-'} "
              f"-> {c.reachability.value}", flush=True)
        out.append((c, rec, j, parts))
    if pool:
        pool.shutdown(cancel_futures=True)
    if why := halted():
        print(f"STOPPED after {len(out)}/{len(records)} advisories: {why}\n"
              "answers so far are cached; rerun the same command once the tier is back", file=sys.stderr)
        return None
    return out


def grade_rows(judged: list[tuple], enrich_mode: str) -> tuple[list[dict], dict]:
    """KEV/EPSS for every coherent CVE, the SSVC tree, and one result row per record in
    digest order (Act first, then by EPSS)."""
    enrich, feed_prov = build_enrichment({cv for c, *_ in judged for cv in _coherent_cves(c)}, mode=enrich_mode)
    graded = sorted(((grade(c, enrichment_map=enrich), c, rec, j, parts) for c, rec, j, parts in judged),
                    key=lambda t: digest_order(t[0]))
    return [_row(*t) for t in graded], feed_prov


def write_run(run_dir: Path, rows: list[dict], prov: dict, text: str, report: str | None = None) -> None:
    """The run directory every grading command writes: results.jsonl, summary.json,
    digest.txt and report.html (and a copy of the report at `report`)."""
    run_dir.mkdir(parents=True)
    with open(run_dir / "results.jsonl", "w") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")
    (run_dir / "summary.json").write_text(json.dumps(prov, indent=2))
    (run_dir / "digest.txt").write_text(text + "\n")
    from .report import render as render_report
    (run_dir / "report.html").write_text(render_report(rows, prov))
    if report:
        Path(report).write_text(render_report(rows, prov))
    print("\n" + text + f"\n\nrun dir: {run_dir}")
    print(f"report: {report or run_dir / 'report.html'}")


def add_judge_args(ap) -> None:
    """The judge, enrichment and egress options `scan` and `drain` share."""
    ap.add_argument("--judge", default="cascade", help="null|jev|local|claude|cascade[:a,b] (default cascade)")
    ap.add_argument("--enrich", default="live", choices=("live", "cache-only"))
    ap.add_argument("--claude-budget", type=float, default=5.0, metavar="USD",
                    help="stop calling claude after this much spend (default 5; unresolved grades like reachable)")
    ap.add_argument("--require-tiers", action="store_true", help="refuse to run if any judge tier is down")
    ap.add_argument("--pkgsrc", action="store_true",
                    help="give the claude judge integrity-verified dependency source (contacts the npm registry)")
    ap.add_argument("--workers", type=int, default=1, metavar="N",
                    help="judge N advisories at once (default 1); each one's cascade stays in order")
    ap.add_argument("--claude-workers", type=int, metavar="N",
                    help="at most N claude calls at once (SSVC_CLAUDE_CONCURRENCY)")
    ap.add_argument("--no-registry-integrity", action="store_true",
                    help="refuse dependency source whose lockfile entry has no integrity hash, instead of "
                         "verifying it against the registry's sha512 for that version "
                         "(SSVC_PKGSRC_REGISTRY_INTEGRITY=0)")
    ap.add_argument("--egress", choices=("any", "shape", "network", "machine"), default="any",
                    help="where app source may be sent: any (default), shape (abstracted call shapes may leave; source stays on your network), network (this machine + "
                         "private network), machine (this machine only); off-machine models then "
                         "see third-party code only (use local/LAN endpoints and `split`)")
    ap.add_argument("--no-escalate-disagreement", action="store_true",
                    help="let a tier's not_reachable settle even when an earlier tier said reachable "
                         "(default: it goes on to the next tier; SSVC_ESCALATE_DISAGREEMENT=0)")
    ap.add_argument("--no-corroborate", action="store_true",
                    help="let a not_reachable from a model floors.toml marks `corroborate` settle alone "
                         "(default: a later split/shape/claude tier must agree; SSVC_CORROBORATE=0)")
    ap.add_argument("--no-pair-over-reachable", action="store_true",
                    help="keep an earlier tier's reachable as a veto: an escalated not_reachable is not held "
                         "for its pair's second read (default: a confirmed pair settles; SSVC_PAIR_OVER_REACHABLE=0)")
    ap.add_argument("--escalate-disagreement", "--corroborate", action="store_true", help=argparse.SUPPRESS)


def apply_judge_env(args) -> None:
    os.environ["SSVC_APP_CODE_EGRESS"] = args.egress
    if args.no_escalate_disagreement:
        os.environ["SSVC_ESCALATE_DISAGREEMENT"] = "0"
    if args.no_corroborate:
        os.environ["SSVC_CORROBORATE"] = "0"
    if args.no_pair_over_reachable:
        os.environ["SSVC_PAIR_OVER_REACHABLE"] = "0"
    os.environ["SSVC_CLAUDE_BUDGET_USD"] = str(args.claude_budget)
    # the malware clear-check may fall back to Claude only in a run that already calls it
    if not getattr(args, "offline", False) and (re.search(r"claude|split|shape", args.judge or "")
                                                or (args.judge or "").strip() == "cascade"):
        os.environ.setdefault("SSVC_MALWARE_FALLBACK", "claude")
    if args.pkgsrc and not args.offline:
        os.environ["SSVC_PKGSRC"] = "1"
    if args.no_registry_integrity:
        os.environ["SSVC_PKGSRC_REGISTRY_INTEGRITY"] = "0"
    if args.claude_workers:
        os.environ["SSVC_CLAUDE_CONCURRENCY"] = str(args.claude_workers)
    args.workers = max(1, args.workers)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("repo", help="checkout with a lockfile: package-lock.json, bun.lock, pnpm-lock.yaml, yarn.lock, Cargo.lock, go.mod, composer.lock, Gemfile.lock, or a Python lock")
    ap.add_argument("--name", help="repo name for the report (default: directory name)")
    ap.add_argument("--exposure", default="unknown",
                    help="exposure class of this app (public-internet, sase-reachable, mesh-only, ...)")
    ap.add_argument("--prod-only", action="store_true", help="skip dev-only dependencies")
    ap.add_argument("--artifact", action="append", metavar="PATH",
                    help="a JVM release artifact (tarball, zip, fat jar, war; repeat for an image's layers "
                         "in order): its jars are the deployed classpath")
    ap.add_argument("--artifact-include", action="append", metavar="GLOB", help="only jars under these archive paths")
    ap.add_argument("--artifact-exclude", action="append", metavar="GLOB",
                    help="skip jars under these archive paths (a bundled CLI client, examples)")
    ap.add_argument("--first-party", action="append", metavar="GROUP",
                    help="Maven group prefix that is the app itself, not a dependency (e.g. org.keycloak)")
    ap.add_argument("--offline", action="store_true", help="OSV + feeds from cache only")
    ap.add_argument("--out", default="runs")
    ap.add_argument("--emit-case", metavar="DIR", help="also write a harness case skeleton here")
    ap.add_argument("--patch-first", action="store_true",
                    help="also grade security fixes that have no advisory yet: newer releases of direct "
                         "dependencies (and SSVC_PATCH_WATCH) whose notes announce security fixes, read from "
                         "their fix commits (patchadv.py; model calls count toward --claude-budget)")
    ap.add_argument("--report", metavar="PATH", help="also write the shareable HTML scan report here "
                    "(a report.html always lands in the run dir)")
    add_judge_args(ap)
    args = ap.parse_args(argv)
    accounting.start("ssvc-scan")
    apply_judge_env(args)

    repo = Path(args.repo).expanduser().resolve()
    name = args.name or repo.name
    artifact = ({"paths": [str(Path(p).expanduser().resolve()) for p in args.artifact],
                 "include": args.artifact_include or [], "exclude": args.artifact_exclude or [],
                 "first_party": args.first_party or []} if args.artifact else None)
    if artifact:
        from . import jvmjars
        jvmjars.register(repo, artifact)
    if args.patch_first:
        os.environ["SSVC_PATCH_FIRST"] = "1"
    records, osv_prov = osv_candidates(repo, name, include_dev=not args.prod_only, offline=args.offline,
                                       artifact=artifact)
    print(f"osv: {json.dumps(osv_prov)}", flush=True)
    if not records:
        print("no advisories for the locked dependency versions")
        return 0

    em = ExposureMap({name.split("/")[-1]: args.exposure}) if args.exposure != "unknown" else None
    try:
        judge = get_judge(args.judge)
    except ValueError as exc:
        print(f"judge: {exc}", file=sys.stderr)
        return 2
    lines, down = preflight(judge)
    print("judge tiers:\n" + "\n".join(lines), flush=True)
    if down and args.require_tiers:
        print(f"tiers down: {', '.join(down)} (--require-tiers)", file=sys.stderr)
        return 2
    t0 = time.monotonic()
    judged = judge_records(records, judge, em, lambda rec: str(repo), args.workers)
    if judged is None:
        return 3
    rows, feed_prov = grade_rows(judged, "cache-only" if args.offline else args.enrich)

    prov = {"repo": str(repo), "name": name, "judge": args.judge, "exposure": args.exposure,
            "osv": osv_prov, "feeds": feed_prov, "judge_wall_s": round(time.monotonic() - t0, 1),
            "tiers_down": down, "claude_spend": dict(SPEND),
            "usage": accounting.totals()}
    run_dir = Path(args.out) / f"scan-{datetime.now():%Y%m%d-%H%M%S}-{name.replace('/', '_')}"
    write_run(run_dir, rows, prov, digest(rows, name, prov), args.report)

    if args.emit_case:
        d = Path(args.emit_case)
        d.mkdir(parents=True, exist_ok=True)
        case_id = d.resolve().name  # `--emit-case .` has d.name == ""; the dir's real name is the case id
        # portable cases record the checkout relative to the case dir (fetch.sh clones into `repo/`)
        rp = repo.resolve()
        repo_field = os.path.relpath(rp, d.resolve()) if rp.is_relative_to(d.resolve()) else str(repo)
        case = {"id": case_id, "description": f"{case_id} (OSV-generated; label each `expect`)",
                "repo": repo_field, "exposure": args.exposure,
                **({"artifact": artifact} if artifact else {}),
                "_note": "enrichment empty: run the harness with --enrich live",
                "enrichment": {},
                "candidates": [{**rec, "pr": f"local/{case_id}#{rec['pr'].rsplit('#', 1)[1]}",
                                "expect": {}} for rec in records]}
        (d / "case.json").write_text(json.dumps(case, indent=2) + "\n")
        print(f"case skeleton: {d / 'case.json'} ({len(records)} candidates to label)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

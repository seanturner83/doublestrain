"""Harness smoke: the null judge over the shipped fixture cases (offline)."""
import json
from pathlib import Path

from doublestrain.harness import run

ROOT = Path(__file__).resolve().parent.parent


def test_null_run_over_fixture_cases(tmp_path, capsys):
    assert run.main(["--cases", str(ROOT / "cases"), "--judge", "null", "--out", str(tmp_path)]) == 0
    (run_dir,) = tmp_path.iterdir()
    s = json.loads((run_dir / "summary.json").read_text())
    rows = [json.loads(ln) for ln in (run_dir / "results.jsonl").read_text().splitlines()]
    labelled = [r for r in rows if r["expect"].get("reachability")]
    assert s["labelled"] == len(labelled) >= 10       # OSV-generated real-* cases may be unlabelled
    # no judge -> nothing resolved but the runtime rule's rows (runtimes.py: Rails/Sinatra on an
    # affected Ruby), nothing wrongly suppressed
    rule = [r for r in labelled if r["got"]["reach_source"] == "runtime-rule"]
    assert all(r["got"]["reachability"] == "reachable" for r in rule)
    assert s["resolved"] == len(rule) and s["false_not_reachable"] == 0
    # not_reachable cases are over-escalated without a judge (that's the gap judges close), and
    # none lands below its oracle; a few advisories stay Attend even when unreachable (php2's
    # composer/composer rows), so their decision already equals the oracle's
    rank = {"Track": 0, "Track*": 1, "Attend": 2, "Act": 3}
    nr = [r for r in labelled if r["expect"]["reachability"] == "not_reachable"]
    assert all(rank[r["got"]["decision"]] >= rank[r["oracle_decision"]] for r in nr)
    assert sum(r["got"]["decision"] != r["oracle_decision"] for r in nr) >= 0.95 * len(nr) > 0


def test_workers_write_the_same_rows_in_the_same_order(tmp_path):
    import json
    outs = []
    for w in ("1", "4"):
        out = tmp_path / w
        assert run.main(["--cases", str(ROOT / "cases"), "--judge", "null", "--out", str(out),
                         "--workers", w, "--case", "npm-qs-parse", "--case", "npm-lodash-template-used"]) == 0
        rows = [json.loads(l) for l in next(out.glob("*/results.jsonl")).read_text().splitlines()]
        outs.append([(r["case"], r["pr"], r["got"]["decision"]) for r in rows])
    assert outs[0] == outs[1] and outs[0]


def test_concurrent_rows_ask_a_cached_question_once(tmp_path):
    import threading
    import time as _t
    from doublestrain.judges import CachedJudge, JudgeResult, ReachQuery, Verdict

    class Slow:
        name, calls = "slow", 0

        def fingerprint(self):
            return "slow"

        def judge(self, q):
            Slow.calls += 1
            _t.sleep(0.2)
            return JudgeResult(Verdict.REACHABLE, 0.9, "slow")
    j = CachedJudge(Slow(), cache_dir=str(tmp_path))
    q = ReachQuery("/x", "npm", "qs", "CVE-1")
    ts = [threading.Thread(target=j.judge, args=(q,)) for _ in range(4)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert Slow.calls == 1


def test_claude_concurrency_cap(monkeypatch):
    import threading
    import time as _t
    from doublestrain.judges import claude_code
    monkeypatch.setenv("SSVC_CLAUDE_CONCURRENCY", "2")
    monkeypatch.setattr(claude_code, "_SEM", [])
    live, peak, lock = [0], [0], threading.Lock()

    def call():
        with claude_code._claude_slot():
            with lock:
                live[0] += 1
                peak[0] = max(peak[0], live[0])
            _t.sleep(0.05)
            with lock:
                live[0] -= 1
    ts = [threading.Thread(target=call) for _ in range(6)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert peak[0] == 2


def test_run_reports_a_spent_claude_budget(tmp_path, monkeypatch, capsys):
    # --claude-budget is a cost cap: when it is hit the rows still come out, but the summary
    # records it, the footer says how many calls were not made, and the exit code is 4 (the
    # 2026-11-21 unchecked replay hit its cap with only a stderr warning to show for it)
    from doublestrain.judges import claude_code
    monkeypatch.setattr(claude_code, "SPEND", {"usd": 60.36, "calls": 512, "over_budget": 3, "refusals": 0})
    monkeypatch.setattr(run, "CLAUDE_SPEND", claude_code.SPEND)
    assert run.main(["--cases", str(ROOT / "cases"), "--judge", "null", "--out", str(tmp_path),
                     "--case", "npm-qs-parse", "--claude-budget", "60"]) == 4
    (run_dir,) = tmp_path.iterdir()
    assert (run_dir / "results.jsonl").read_text().strip()
    s = json.loads((run_dir / "summary.json").read_text())
    assert s["run"]["claude_spend"]["over_budget"] == 3 and "halted" not in s["run"]
    err = capsys.readouterr().err
    assert "BUDGET: claude budget $60.00 spent after $60.36; 3 claude calls not made" in err
    # no cap hit: exit 0 and a zero in the summary
    monkeypatch.setattr(claude_code, "SPEND", {"usd": 1.0, "calls": 9, "over_budget": 0, "refusals": 0})
    monkeypatch.setattr(run, "CLAUDE_SPEND", claude_code.SPEND)
    out2 = tmp_path / "b"; out2.mkdir()
    assert run.main(["--cases", str(ROOT / "cases"), "--judge", "null", "--out", str(out2), "--case", "npm-qs-parse"]) == 0
    (run_dir2,) = out2.iterdir()
    assert json.loads((run_dir2 / "summary.json").read_text())["run"]["claude_spend"]["over_budget"] == 0


def test_run_stops_when_an_endpoint_tier_is_halted(tmp_path, monkeypatch, capsys):
    # a 402/401 on an endpoint tier (judges/local.py DEAD) stops the run: no rows judged
    # without the tier, the summary says why, exit 3
    from doublestrain.judges import local
    monkeypatch.setattr(local, "DEAD", {"workstation": "workstation tier stopped: HTTP 402"})
    assert run.main(["--cases", str(ROOT / "cases"), "--judge", "null", "--out", str(tmp_path),
                     "--case", "npm-qs-parse"]) == 3
    (run_dir,) = tmp_path.iterdir()
    assert (run_dir / "results.jsonl").read_text() == ""
    s = json.loads((run_dir / "summary.json").read_text())
    assert "HTTP 402" in s["run"]["halted"] and s["run"]["rows_written"] == 0
    assert "STOPPED after 0/" in capsys.readouterr().err

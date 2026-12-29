"""Usage ledger: every model call is tagged and counted; no prompt or answer text."""
import json

from doublestrain import accounting
from doublestrain.judges import claude_code as cc


def test_claude_call_is_recorded_with_tags_and_no_content(tmp_path, monkeypatch):
    env = {"total_cost_usd": 0.12, "num_turns": 3, "session_id": "s-1",
           "usage": {"input_tokens": 10, "output_tokens": 20, "cache_read_input_tokens": 300},
           "structured_output": {"verdict": "unsure", "rationale": "SECRET-ANSWER"}}

    class P:
        stdout, stderr, returncode = json.dumps(env), "", 0
    monkeypatch.setattr(cc.subprocess, "run", lambda *a, **k: P())
    accounting.start("ssvc-test", "run-1")
    with accounting.tag(case="c1"), accounting.tag(cve="CVE-1", package="pkg"):
        assert cc.run_claude("claude", "SECRET-PROMPT", "sys", {}, cwd=tmp_path, model="opus",
                             timeout=5, purpose="shape")
    text = (tmp_path / "accounting.jsonl").read_text()
    assert "SECRET" not in text
    d = json.loads(text)
    assert {k: d[k] for k in ("tool", "run", "case", "cve", "package", "kind", "purpose", "model", "outcome")} == {
        "tool": "ssvc-test", "run": "run-1", "case": "c1", "cve": "CVE-1", "package": "pkg",
        "kind": "claude", "purpose": "shape", "model": "opus", "outcome": "ok"}
    assert d["cost_usd"] == 0.12 and d["cache_read_tokens"] == 300 and d["session_id"] == "s-1"
    assert any(r["purpose"] == "shape" and r["calls"] == 1 for r in accounting.totals())


def test_limit_and_endpoint_calls_and_usage_report(tmp_path, monkeypatch, capsys):
    env = {"is_error": True, "result": "You've hit your session limit · resets 1:50pm (Europe/London)"}

    class P:
        stdout, stderr, returncode = json.dumps(env), "", 1
    monkeypatch.setattr(cc.subprocess, "run", lambda *a, **k: P())
    monkeypatch.setenv("SSVC_CLAUDE_WAIT_ON_LIMIT", "0")
    assert cc.run_claude("claude", "p", "s", {}, cwd=tmp_path, model="sonnet", timeout=5, purpose="spec") is None

    from doublestrain.judges.local import OpenAIJudge
    monkeypatch.setenv("SSVC_LOCAL_MODEL", "m")
    j = OpenAIJudge("local")
    monkeypatch.setattr(j, "_req", lambda *a: {"usage": {"prompt_tokens": 7, "completion_tokens": 3},
                                               "choices": [{"message": {"content": '{"verdict": "unsure"}'}}]})
    j.complete("s", "u", {"properties": {}}, purpose="match")
    lines = [json.loads(x) for x in (tmp_path / "accounting.jsonl").read_text().splitlines()]
    assert [(x["kind"], x["purpose"], x["outcome"]) for x in lines] == [("claude", "spec", "limit"),
                                                                      ("endpoint", "match", "ok")]
    assert lines[1]["input_tokens"] == 7 and lines[1]["endpoint"] == "local"
    assert accounting.main(["--since", "1h", "--by", "kind,purpose"]) == 0
    out = capsys.readouterr().out
    assert "claude" in out and "endpoint" in out and "match" in out


def test_ledger_off(tmp_path, monkeypatch):
    monkeypatch.setenv("SSVC_ACCOUNTING_LOG", "off")
    accounting.record("claude", "spec", model="m")
    assert not list(tmp_path.iterdir())


def test_endpoint_retries_throttling_and_records_status(tmp_path, monkeypatch):
    import io
    import urllib.error
    from doublestrain.judges import local
    from doublestrain.judges.local import OpenAIJudge
    monkeypatch.setenv("SSVC_LOCAL_MODEL", "m")
    monkeypatch.setattr(local.time, "sleep", lambda s: None)
    monkeypatch.setattr(local, "DEAD", {})
    j = OpenAIJudge("local")
    calls = []

    def flaky(*a):
        calls.append(1)
        if len(calls) < 3:
            raise urllib.error.HTTPError("u", 429, "Too Many Requests", {"Retry-After": "1"}, io.BytesIO(b""))
        return {"choices": [{"message": {"content": '{"verdict": "unsure"}'}}]}
    monkeypatch.setattr(j, "_req", flaky)
    d, err = j.complete("s", "u", {"properties": {}})
    assert d == {"verdict": "unsure"} and len(calls) == 3

    def refused(*a):
        raise urllib.error.HTTPError("u", 402, "Payment Required", {}, io.BytesIO(b"no credit"))
    monkeypatch.setattr(j, "_req", refused)
    d, err = j.complete("s", "u", {"properties": {}})
    assert d is None and "402" in err and "no credit" in err      # not retried: it won't get better
    lines = [json.loads(x) for x in (tmp_path / "accounting.jsonl").read_text().splitlines()]
    assert (lines[0]["outcome"], lines[0]["retries"]) == ("ok", 2)
    assert (lines[1]["outcome"], lines[1]["http_status"]) == ("error", 402) and "retries" not in lines[1]
    # 402 stops the tier: the next call fails without asking, and the run/scan loops see halted()
    assert "HTTP 402" in local.halted()
    calls.clear()
    monkeypatch.setattr(j, "_req", flaky)
    d, err = j.complete("s", "u", {"properties": {}})
    assert d is None and "stopped" in err and not calls
    assert list(local.DEAD) == ["local"]          # only this tier

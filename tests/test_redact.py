"""Secret-shaped values are redacted from judge text (redact.py); ordinary code and hashes are not."""
import pytest

from doublestrain.judges.base import JudgeResult, Verdict
from doublestrain.redact import redact, redact_judge

# Built at runtime so no real-looking credential sits in the source as one literal.
GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
AWS = "AKIA" + "IOSFODNN7EXAMPLE"
WFR = "wfr_" + "abcdefghijklmnop1234"
PK = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow" + "IBAAKCAQEA\n-----END RSA PRIVATE KEY-----"


@pytest.mark.parametrize("text,kind", [
    (f"config/initializers/github.rb:3 - token = '{GH}'", "github-token"),
    (f"aws key {AWS} in deploy.yml", "aws-key"),
    (f"WAFER={WFR}", "wafer-key"),
    (f"key.pem:1 {PK}", "private-key"),
    ("DATABASE_URL=postgres://app:s3cretPassw0rd@db:5432/app", "url-password"),
    ('config.yml:4 - password: "hunter2hunter2"', "secret"),
    ("settings.py:9 - SECRET_KEY = 'django-insecure-abc123xyz'", "secret"),
    (".env:2 STRIPE_API_KEY=live_9f8e7d6c5b4a", "secret"),
    ("export GITHUB_TOKEN=abcdef123456", "secret"),
])
def test_secrets_are_redacted(text, kind):
    out = redact(text)
    assert f"[REDACTED:{kind}]" in out
    for v in (GH, AWS, WFR, "s3cretPassw0rd", "hunter2hunter2", "django-insecure-abc123xyz", "live_9f8e7d6c5b4a", "abcdef123456"):
        assert v not in out


@pytest.mark.parametrize("text", [
    "app/models/user.rb:12 - has_secure_password",
    "lib/auth.ts:40 - const token = req.headers.authorization",
    "config/app.rb:3 - password: ENV['DB_PASSWORD']",
    'config.yml:4 - api_key: "${API_KEY}"',
    ".env.example:1 SECRET_KEY=changeme",
    "integrity sha512-HV1Cm0Q3ZrpCR1PmkL0ta9iFH5yAo2wbe7pUWfdU/1NLHtbVbpjoY0iqbS0VswaSaYwF52h9x/1HyCrT/6LRKpLwA==",
    "commit 80c96ede2a1f3b4c5d6e7f8091a2b3c4d5e6f708 fixes the cache key",
    "lockfile resolves next 16.4.2; GHSA-mfr8-8qww-v76h CVE-2026-119790",
    # prose and code the first version misread (seen in real judge text)
    "BIGBLUEBUTTON_SECRET= (empty) in the sample env",
    "SESSION_SECRET = WEBUI_SECRET_KEY",
    "OPENAI_API_KEYS = [url.strip() for url in raw]",
    'api_key="os.environ/oidc/file/..."',
])
def test_ordinary_code_and_hashes_pass_through(text):
    assert redact(text) == text


def test_judge_results_are_redacted_when_serialised_including_the_trail():
    inner = JudgeResult(Verdict.UNSURE, 0.4, "split", rationale=f"saw {GH}", evidence=[f"a.rb:1 {AWS}"])
    r = JudgeResult(Verdict.REACHABLE, 0.8, "claude", rationale=f"the key {WFR} is loaded",
                    evidence=["config/x.rb:3 - token = '" + GH + "'"], trail=[inner.to_dict()])
    d = r.to_dict()
    blob = repr(d)
    assert GH not in blob and AWS not in blob and WFR not in blob
    assert "[REDACTED:wafer-key]" in d["rationale"] and d["evidence"][0].startswith("config/x.rb:3")
    assert redact_judge({"trail": [{"rationale": GH}]})["trail"][0]["rationale"] == "[REDACTED:github-token]"


def test_report_redacts_rows_from_older_runs():
    from doublestrain.report import render
    row = {"pr": "x#1", "package": "p", "version": "1", "ids": ["CVE-1"], "decision": "Attend", "reason": "r",
           "reachability": "reachable", "judge": {"verdict": "reachable", "confidence": 0.8, "source": "claude",
                                                  "rationale": f"found {GH}", "evidence": [], "trail": []}}
    html = render([row], {"name": "t"})
    assert GH not in html and "REDACTED:github-token" in html

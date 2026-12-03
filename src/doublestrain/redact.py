"""Redact secret-shaped strings from judge output before it is stored or shown.

The reachability judges read the app's checkout, and their rationale and evidence (which
quote code) land in results.jsonl, the judge cache and the HTML report, which people share.
Text the judges read is partly untrusted: advisory text (unreviewed repository advisories
included) and, for provisional rows, conditions a model derived from upstream commits that
any contributor can write. Injected text could steer a judge to quote a credential from the
checkout into its rationale. The judges never need a secret's value to answer, so values
that look like credentials are replaced with `[REDACTED:<kind>]` wherever judge text is
serialized (`JudgeResult.to_dict`) and again when a report is rendered.

Patterns are deliberately specific (known token formats, private keys, credentials in URLs,
quoted values assigned to secret-named keys, `.env`-style lines) so code and prose stay
readable; a generic high-entropy rule would redact hashes, integrity strings and ids.
"""
from __future__ import annotations

import re

_TOKENS = [
    ("private-key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)", re.S)),
    ("aws-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_.-]{36,}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("slack-token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    ("stripe-key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("openai-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b")),
    ("wafer-key", re.compile(r"\bwfr_[A-Za-z0-9_-]{16,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
]
# scheme://user:password@host -> the password part
_URL_CRED = re.compile(r"(\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@'\"]{1,64}:)([^\s@/'\"]{3,})(@)", re.I)
# a quoted value assigned to a secret-named key: password: "...", api_key = '...', "client_secret": "..."
_ASSIGN = re.compile(
    r"""((?:\b|["'])(?:[a-z0-9_]*?)(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|"""
    r"""access[_-]?token|refresh[_-]?token|private[_-]?key|client[_-]?secret|signing[_-]?key|encryption[_-]?key)"""
    r"""(?:[a-z0-9_]*?)["']?\s*[:=]>?\s*)(["'])([^"'\s]{6,})(\2)""", re.I)
# .env / shell lines: SOME_SECRET=value, export API_TOKEN=value (unquoted values)
_ENV = re.compile(r"(^|\n|\s)((?:export\s+)?[A-Z][A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|PRIVATE_KEY|"
                  r"CLIENT_SECRET|SIGNING_KEY)[A-Z0-9_]*\s*=\s*)([^\s'\"#]{6,})")
_SAFE_VALUE = re.compile(r"^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|process\.env\.[A-Za-z_][\w]*|ENV\[.*|os\.environ.*|"
                         r"<[^>]*>|x{4,}|\*{4,}|changeme|example|placeholder|your[_-].*|test|dummy|null|none|true|false|"
                         r"\(?empty\)?\.?|[\[(].*|.*\(.*)$", re.I)
_ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")        # another variable's NAME (FOO = OTHER_VAR), not a value


def redact(text):
    """`text` with credential-shaped values replaced; non-strings pass through."""
    if not isinstance(text, str) or not text:
        return text
    for kind, rx in _TOKENS:
        text = rx.sub(f"[REDACTED:{kind}]", text)
    text = _URL_CRED.sub(lambda m: m.group(1) + "[REDACTED:url-password]" + m.group(3), text)
    text = _ASSIGN.sub(lambda m: m.group(0) if _SAFE_VALUE.match(m.group(3))
                       else m.group(1) + m.group(2) + "[REDACTED:secret]" + m.group(4), text)
    text = _ENV.sub(lambda m: m.group(0) if _SAFE_VALUE.match(m.group(3)) or _ENV_NAME.match(m.group(3))
                    else m.group(1) + m.group(2) + "[REDACTED:secret]", text)
    return text


def redact_judge(d: dict) -> dict:
    """A JudgeResult dict (or trail entry) with its free text redacted, recursively for the trail."""
    if not isinstance(d, dict):
        return d
    out = dict(d)
    for k in ("rationale", "note"):
        if k in out:
            out[k] = redact(out[k])
    if isinstance(out.get("evidence"), list):
        out["evidence"] = [redact(e) for e in out["evidence"]]
    if isinstance(out.get("trail"), list):
        out["trail"] = [redact_judge(t) for t in out["trail"]]
    return out

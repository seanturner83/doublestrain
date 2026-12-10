"""Advisories that turn on which cryptographic algorithm, curve, key type or token/certificate
format is in use (cryptoalgs).

py11's one wrong pair call with an Opus matcher was Weblate's `cryptography` row (SECT-curve
subgroup check, CVE-2026-26007): matcher and second read both found that the COSE key path
allows only P-256/384/521 and stopped there. The label's route is another one: WebAuthn
attestation statements carry X.509 certificates, and the key inside a certificate is whatever
curve its sender chose. The call sites were among the 47 the callers note found, but it shows
ten, alphabetically. Two things went wrong and neither is specific to that advisory:

- the reasoning: a restriction on one route was taken to cover every route. For this class of
  advisory the algorithm is often not chosen in code at all: it arrives in a key, a certificate
  or a token header, or is negotiated. `reasoning_note` says so in the advisory text, so every
  tier reads it, the bare second read included.
- the evidence: `key_sites_note` (pypi) lists where the app and the distributions it imports
  load keys and certificates from bytes, a few per distribution so that no one distribution
  crowds out the rest.

Widening only: both say where else to look. Neither clears a row or narrows an advisory, and
`terms` errs towards firing (a wasted note costs tokens; a missed one is the Weblate row).
"""
from __future__ import annotations

import functools
import os
import re
from pathlib import Path

_TERMS = re.compile(
    r"\b(?:sec[pt]\d{3}[rk]\d|SECT|SECP|P-?(?:192|224|256|384|521)|prime256v1|brainpool\w*|curve25519|x25519|x448|ed25519|ed448"
    r"|(?:NIST|binary|prime|elliptic)[- ]curves?|ECDSA|ECDH|EdDSA|RSA|DSA|Diffie-Hellman|PKCS ?#?\d+|RSASSA|PSS|OAEP"
    r"|(?:HS|RS|ES|PS)(?:256|384|512)|algorithm confusion|MD5|SHA-?1|CBC|ECB|GCM|ChaCha20|AES(?:-\w+)?|3DES|RC4"
    r"|small[- ]order|subgroup|invalid curve|key (?:size|length)|weak keys?|X\.?509|JWK|JWT|JWS|JWE|COSE)\b", re.I)


def enabled() -> bool:
    """SSVC_CRYPTOALG_NOTES=0 turns both notes off (to measure them against unchanged prompts)."""
    return os.environ.get("SSVC_CRYPTOALG_NOTES", "1").strip().lower() not in ("0", "false", "off", "no")


def terms(advisory: str, vuln_symbols=()) -> list[str]:
    """The algorithm / key-type / format words the advisory (or its symbols) names; [] when none."""
    text = f"{advisory or ''} {' '.join(map(str, vuln_symbols or ()))}"
    out = []
    for m in _TERMS.finditer(text):
        t = m.group(0).lower()
        if t not in out:
            out.append(t)
    return out


def reasoning_note(advisory: str, vuln_symbols=()) -> str:
    """'' unless the advisory names an algorithm; else the routes by which one is chosen."""
    ts = terms(advisory, vuln_symbols) if enabled() else []
    if not ts:
        return ""
    return ("\n\n[doublestrain note on advisories about a cryptographic algorithm, curve, key type or token/certificate "
            f"format (this one names: {', '.join(ts[:6])}). Which algorithm is in use is often not decided in the app's "
            "code: it arrives with the data. Before concluding the affected case never occurs, account for every route: "
            "(1) keys and certificates parsed from input (PEM, DER, JWK, COSE, SSH keys, X.509 certificates and chains: "
            "attestation statements, client certificates, SAML or XML signatures, S/MIME, webhook signing keys): the "
            "sender picks the key type and curve, and a loader accepts whatever it is given; (2) an algorithm named in "
            "the message itself (a JWT/JWS/JWE `alg` or `enc` header, a COSE algorithm id, a certificate's signature "
            "algorithm); (3) negotiated and default algorithms (TLS, SSH, a library's defaults), which no call site "
            "names; (4) the libraries the app uses doing any of these on its behalf. A check on one route (an "
            "allow-list of curves for keys in one format) covers that route and no other: certificates and keys parsed "
            "elsewhere are separate routes. A route you have not read is not a route ruled out.]")


# Loaders whose key type, curve or algorithm comes from the bytes they are given (pyca/cryptography,
# PyJWT, jwcrypto, python-jose, authlib, PyNaCl, pyOpenSSL, asn1crypto names). Text matches, like pycallers.
_LOADERS = ("load_pem_x509_certificate", "load_der_x509_certificate", "load_pem_x509_certificates",
            "load_der_x509_certificates", "load_pem_public_key", "load_der_public_key", "load_ssh_public_key",
            "load_ssh_public_identity", "load_pem_x509_csr", "load_der_x509_csr", "load_pkcs12", "load_key_and_certificates",
            "load_pem_pkcs7_certificates", "load_der_pkcs7_certificates", "from_encoded_point", "from_public_bytes",
            "from_jwk", "import_from_pem", "load_certificate", "load_publickey", "PyJWK", "PyJWKClient",
            "get_unverified_header")
PER_DIST, MAX_DISTS = 3, 14


@functools.lru_cache(maxsize=64)
def _sites(repo_path: str) -> tuple:
    """((owner, ((rel, line, name), ...), total), ...): the app first, then distributions by name."""
    from . import pycallers
    by: dict[str, list] = {}
    for owner, rel, n, name, line in pycallers._hits(pycallers._files_naming(repo_path, _LOADERS), list(_LOADERS)):
        if line.startswith(("from ", "import ")) or line.rstrip(",") == name:      # an import, not a use
            continue
        rows = by.setdefault(owner, [])
        if not any(r[0] == rel and r[2] == name for r in rows):          # one line per file and loader
            rows.append((rel, n, name))
    return tuple((o, _pick(by[o]), len(by[o])) for o in sorted(by, key=lambda o: (o != "app", o)))


def _pick(rows: list) -> tuple:
    """PER_DIST sites, one per loader before a second of any, certificate loaders first: the
    certificate route is the one a reader of the key-handling code doesn't think of."""
    order = sorted({r[2] for r in rows}, key=lambda n: ("x509" not in n and "certificate" not in n.lower(), _LOADERS.index(n)))
    byname = {n: sorted(r for r in rows if r[2] == n) for n in order}
    out = []
    while len(out) < PER_DIST and any(byname.values()):
        for n in order:
            if byname[n] and len(out) < PER_DIST:
                out.append(byname[n].pop(0))
    return tuple(out)


def key_sites_note(repo_path: str, ecosystem: str, dependency: str, version: str, advisory: str, vuln_symbols=()) -> str:
    """pypi rows whose advisory names an algorithm: where keys and certificates are loaded from
    bytes, in the app and in the distributions it imports (not the vulnerable one: its own
    loaders are the advisory's subject). '' when the advisory names none or nothing is found."""
    if ecosystem != "pypi" or not enabled() or not terms(advisory, vuln_symbols):
        return ""
    from .. import pylock
    dep = pylock.normalize(dependency)
    rows = [r for r in _sites(str(Path(repo_path).expanduser())) if r[0] == "app" or r[0].rsplit("@", 1)[0] != dep]
    if not rows:
        return ""
    lines = ["WHERE KEYS AND CERTIFICATES ARE LOADED FROM BYTES (text matches: read each before relying on it). At each "
             "of these the key type, curve or algorithm is whatever the bytes say, unless the code around it checks. In "
             "the app and in installed distributions the app imports:"]
    for owner, sites, total in rows[:MAX_DISTS]:
        more = f" (+{total - len(sites)} more)" if total > len(sites) else ""
        lines.append(f"  {owner}: " + "; ".join(f"{rel}:{n} {name}" for rel, n, name in sites) + more)
    if len(rows) > MAX_DISTS:
        lines.append(f"  ... and {len(rows) - MAX_DISTS} more distributions: " + ", ".join(r[0] for r in rows[MAX_DISTS:MAX_DISTS + 12]))
    lines.append("  Whether attacker-supplied bytes reach one of these (an uploaded or posted certificate, an attestation, a "
                 "token, a federation or webhook key) is the question; a distribution here runs in the app.")
    return "\n".join(lines)

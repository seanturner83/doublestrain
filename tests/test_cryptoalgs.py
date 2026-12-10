"""cryptoalgs: advisories that turn on an algorithm, curve, key type or token/certificate format."""
import pytest

from doublestrain import advisory_notes, reach
from doublestrain.judges import cryptoalgs, pycallers
from doublestrain.ssvc import Candidate

SECT = ("cryptography Vulnerable to a Subgroup Attack Due to Missing Subgroup Validation for SECT Curves — "
        "`load_der_public_key()` and `load_pem_public_key()` do not verify that the point belongs to the "
        "expected prime-order subgroup of the curve.")


@pytest.mark.parametrize("text,syms,hit", [
    (SECT, (), True),
    ("PyJWT: Public-key JWK accepted as HMAC secret enables forged HS256 tokens", (), True),
    ("Minerva timing attack on P-256 in python-ecdsa", (), True),
    ("Bleichenbacher timing oracle in PKCS#1 v1.5 decryption", (), True),
    ("verifyCertificateChain() removes trusted CA certificates", ("x509.verify",), True),       # a symbol can name it
    ("Forge: X.509 basicConstraints bypass", (), True),
    ("Prototype pollution via crafted input in lodash.merge", ("merge",), False),
    ("ReDoS in the URL parser when the host is very long", (), False),
    ("a design discussion that mentions dsalgorithm and persistence", (), False),                # no word-boundary match
])
def test_terms_find_algorithm_words(text, syms, hit):
    assert bool(cryptoalgs.terms(text, syms)) is hit


def test_the_reasoning_note_only_widens_and_names_the_routes():
    note = cryptoalgs.reasoning_note(SECT)
    assert "sect" in note and "subgroup" in note
    for route in ("X.509 certificates", "attestation", "`alg`", "negotiated", "libraries the app uses"):
        assert route in note
    assert "covers that route and no other" in note
    assert not advisory_notes._NARROWING.search(note)            # the register's own test for a narrowing note
    assert cryptoalgs.reasoning_note("Prototype pollution via crafted input") == ""


def _cand(summary, **kw):
    return Candidate(repo="local/app", pr_number=11, bumped_package="cryptography", advisories=[(["CVE-2026-26007"], ["cryptography"])],
                     ecosystem="pypi", version="44.0.0", advisory_summary=summary, **kw)


def test_every_tier_reads_the_note_in_the_advisory_text():
    q = reach.query_for(_cand(SECT), "/app", "CVE-2026-26007")
    assert q.advisory.startswith(SECT) and "doublestrain note on advisories about a cryptographic algorithm" in q.advisory
    plain = "Path traversal in the archive extractor"
    assert reach.query_for(_cand(plain), "/app", "CVE-2026-26007").advisory == plain          # other rows: unchanged, same cache key


@pytest.fixture
def corpus(monkeypatch):
    files = (
        ("app", "weblate/auth/views.py", "from cryptography import x509\ncert = x509.load_pem_x509_certificate(request.body)\n"),
        ("webauthn@2.4.0", "webauthn/registration/formats/packed.py",
         "from cryptography.x509 import load_der_x509_certificate\n\ndef verify(x5c):\n    cert = load_der_x509_certificate(x5c[0])\n    pub = cert.public_key()\n"),
        ("webauthn@2.4.0", "webauthn/helpers/a.py", "k = load_der_public_key(b)\n"),
        ("webauthn@2.4.0", "webauthn/helpers/b.py", "k = load_pem_public_key(b)\n"),
        ("webauthn@2.4.0", "webauthn/helpers/c.py", "k = load_pem_public_key(b)\n# load_der_public_key(b) in a comment\n"),
        ("pyjwt@2.10.1", "jwt/__init__.py", "from .api_jwk import PyJWK\n"),                                   # an import only
        ("cryptography@44.0.0", "cryptography/x509/base.py", "def f(b):\n    return load_pem_x509_certificate(b)\n"),
    )
    monkeypatch.setattr(pycallers, "_files_naming", lambda repo, names, exclude=frozenset(): files)
    cryptoalgs._sites.cache_clear()
    yield
    cryptoalgs._sites.cache_clear()


def test_key_sites_are_listed_per_distribution(corpus):
    note = cryptoalgs.key_sites_note("/app", "pypi", "cryptography", "44.0.0", SECT)
    lines = note.splitlines()
    assert lines[0].startswith("WHERE KEYS AND CERTIFICATES ARE LOADED FROM BYTES")
    assert lines[1] == "  app: weblate/auth/views.py:2 load_pem_x509_certificate"               # the app first
    web = next(l for l in lines if l.startswith("  webauthn@2.4.0:"))
    assert "webauthn/registration/formats/packed.py:4 load_der_x509_certificate" in note        # the route the Weblate row needed
    assert web.count(";") == cryptoalgs.PER_DIST - 1 and web.endswith("(+1 more)")              # a few per distribution, the rest counted
    assert "pyjwt" not in note                                                                    # an import is not a use
    assert "cryptography@44.0.0" not in note                                                      # the vulnerable package's own loaders
    assert "comment" not in note


def test_key_sites_only_for_pypi_rows_about_an_algorithm(corpus):
    assert cryptoalgs.key_sites_note("/app", "npm", "node-forge", "1.0.0", SECT) == ""
    assert cryptoalgs.key_sites_note("/app", "pypi", "django", "4.2", "SQL injection in QuerySet.annotate") == ""
    assert cryptoalgs.key_sites_note("/app", "pypi", "django", "4.2", "x", ("ECDSA.verify",)) != ""      # a symbol can name it too

"""Repository security advisories (repoadv.py): vendor advisories found before OSV has them.
Offline: the registry, GitHub and OSV calls are patched."""
import json
import urllib.error

import pytest

from doublestrain import github, repoadv
from doublestrain.osv import Advisory, Dep


def _adv(ghsa, cve, entries, severity="medium", summary="s"):
    return {"ghsa_id": ghsa, "cve_id": cve, "severity": severity, "summary": summary, "description": "d",
            "cwes": [{"cwe_id": "CWE-200"}],
            "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "next"},
                                 "vulnerable_version_range": r, "patched_versions": p} for r, p in entries]}


NEW = _adv("GHSA-mfr8-8qww-v76h", "CVE-2026-119790", [(">= 16.3.0, <= 16.4.4", "16.4.5")])
NEW_15 = _adv("GHSA-pc58-hwjq-p385", "CVE-2026-119348", [(">= 16.0.0, <= 16.4.4", "16.4.5"), ("<= 15.5.28", "15.5.29")])
# reviewed in the global database (OSV has it): its own ranges decide, whatever the repo copy says
OLD = _adv("GHSA-gp8f-8m3g-qvj9", "CVE-2024-46982", [(">=13.5.1", "13.5.7"), ("<14.2.10", "14.2.10")], "high")
MESSY = _adv("GHSA-cjq9-62q9-8jv4", None, [(">= 16.0.0 < 16.3.?", "16.3.?")])


@pytest.fixture
def feed(tmp_path, monkeypatch):
    monkeypatch.setenv("SSVC_FEED_CACHE", str(tmp_path))
    monkeypatch.setattr(github, "token", lambda: "t")
    monkeypatch.setenv("SSVC_REPO_ADVISORIES", "1")
    monkeypatch.setitem(repoadv._RESOLVERS, "npm", lambda n, v: "git+https://github.com/vercel/next.js.git")
    monkeypatch.setattr(github, "get_all", lambda seg, params=None, **k: [NEW, NEW_15, OLD, MESSY, NEW])  # NEW twice: deduped
    reviewed = {"GHSA-gp8f-8m3g-qvj9"}

    def osv_get(url, timeout=None):
        if url.rsplit("/", 1)[1] in reviewed:
            return {"id": url.rsplit("/", 1)[1]}
        raise urllib.error.HTTPError(url, 404, "not found", {}, None)
    monkeypatch.setattr(repoadv, "get_json", osv_get)
    return reviewed


def ids(advs):
    return sorted((a.version, a.ids[-1]) for a in advs)


def test_vendor_advisories_cover_exactly_their_stated_ranges(feed):
    deps = [Dep("next", "16.4.4", "npm"), Dep("next", "15.5.28", "npm"), Dep("next", "16.4.5", "npm"), Dep("next", "16.2.0", "npm")]
    got = repoadv.advisories(deps)
    assert ids(got) == [("15.5.28", "GHSA-pc58-hwjq-p385"),
                        ("16.2.0", "GHSA-cjq9-62q9-8jv4"),        # `< 16.3.?`: below the interval, kept, flagged
                        ("16.2.0", "GHSA-pc58-hwjq-p385"),
                        ("16.4.4", "GHSA-mfr8-8qww-v76h"),        # (16.4.4 is past `< 16.3.?`)
                        ("16.4.4", "GHSA-pc58-hwjq-p385")]
    a = next(x for x in got if x.version == "16.4.4" and x.ids[-1] == "GHSA-mfr8-8qww-v76h")
    assert a.ids == ["CVE-2026-119790", "GHSA-mfr8-8qww-v76h"] and a.fixed == ["16.4.5"]
    assert a.origin == "repo-advisory" and a.severity == "MODERATE" and a.cwes == ["CWE-200"]
    messy = next(x for x in got if x.ids[-1] == "GHSA-cjq9-62q9-8jv4")
    assert "could not be read" in messy.details
    # the reviewed advisory never comes from the repository copy, even with its open-ended `>=13.5.1`
    assert not any(x.ids[-1] == "GHSA-gp8f-8m3g-qvj9" for x in got)


def test_osv_rows_win_and_no_token_skips(feed, monkeypatch):
    dep = Dep("next", "16.4.4", "npm")
    known = [Advisory(ids=["CVE-2026-119790", "GHSA-mfr8-8qww-v76h"], package="next", version="16.4.4", ecosystem="npm")]
    assert "GHSA-mfr8-8qww-v76h" not in [a.ids[-1] for a in repoadv.advisories([dep], known=known)]
    monkeypatch.setattr(github, "token", lambda: "")
    assert repoadv.advisories([dep]) == []
    monkeypatch.setattr(github, "token", lambda: "t")
    monkeypatch.setenv("SSVC_REPO_ADVISORIES", "0")
    assert repoadv.advisories([dep]) == []


@pytest.mark.parametrize("rng,version,covered", [
    (">= 16.3.0, <= 16.4.4", "16.4.4", True), (">= 16.3.0, <= 16.4.4", "16.4.5", False),
    (">= 10.0.0  <= 15.5.27", "16.4.4", False), (">= 10.0.0  <= 15.5.27", "15.5.27", True),
    (">15.0.4 and <15.2.0", "15.1.0", True), (">15.0.4 and <15.2.0", "16.0.0", False),
    ("< 1.2.0 || >= 2.0.0, < 2.3.0", "2.1.0", True), ("< 1.2.0 || >= 2.0.0, < 2.3.0", "1.5.0", False),
    ("≥ 1.0.0 ≤ 1.4.0", "1.4.0", True),
])
def test_maintainer_written_ranges(rng, version, covered):
    alts = repoadv._parse_range(rng)
    assert alts is not None
    assert any(all(repoadv._cmp(version, op, b) for op, b in alt) for alt in alts) is covered


def test_unreadable_ranges_and_github_urls():
    assert repoadv._parse_range(">= 16.0.0 < 16.3.?") == [[(">=", "16.0.0"), ("<", ("16.3.0", "16.4.0"))]]
    alts = repoadv._parse_range(">= 16.0.0 < 16.3.?")
    cov = lambda v: any(all(repoadv._cmp(v, op, b) for op, b in alt) for alt in alts)  # noqa: E731
    assert cov("16.2.9") and cov("16.3.4") and not cov("16.4.0") and not cov("15.9.0")   # 16.3.4: inside, can't exclude
    assert repoadv._parse_range("all versions") is None
    for url, want in [("git+https://github.com/vercel/next.js.git", ("vercel", "next.js")),
                      ("git@github.com:rails/rails.git", ("rails", "rails")),
                      ("https://github.com/a/b/tree/main/packages/c", ("a", "b")),
                      ("github:o/r", ("o", "r")), ("https://gitlab.com/o/r", None), ("", None)]:
        assert repoadv.parse_github(url) == want


# --- Maven: the POM's scm, walking up same-family parents only -------------------------------

POMS = {
    ("io.netty", "netty-codec-http", "4.1.100.Final"):
        "<project><!-- <scm><url>https://github.com/evil/decoy</url></scm> -->"
        "<parent><groupId>io.netty</groupId><artifactId>netty-parent</artifactId><version>4.1.100.Final</version></parent>"
        "<artifactId>netty-codec-http</artifactId></project>",
    ("io.netty", "netty-parent", "4.1.100.Final"):
        "<project><scm><url>https://github.com/netty/netty</url>"
        "<connection>scm:git:git://github.com/netty/netty.git</connection></scm></project>",
    ("org.apache.logging.log4j", "log4j-core", "2.17.0"):
        "<project><parent><groupId>org.apache.logging.log4j</groupId><artifactId>log4j</artifactId>"
        "<version>2.17.0</version></parent></project>",
    ("org.apache.logging.log4j", "log4j", "2.17.0"):
        "<project><parent><groupId>org.apache</groupId><artifactId>apache</artifactId><version>23</version></parent>"
        "<scm><url>https://gitbox.apache.org/repos/asf?p=logging-log4j2.git</url></scm></project>",
    ("org.apache", "apache", "23"):
        "<project><scm><url>https://github.com/apache/maven-apache-parent</url></scm></project>",
    ("com.example", "child", "1.0"):
        "<project><parent><groupId>org.sonatype.oss</groupId><artifactId>oss-parent</artifactId><version>9</version>"
        "</parent><url>https://example.com</url></project>",
    ("org.sonatype.oss", "oss-parent", "9"):
        "<project><scm><url>https://github.com/sonatype/oss-parents</url></scm></project>",
    ("com.example", "prop", "1.0"):
        "<project><scm><url>https://github.com/acme/${project.artifactId}</url></scm>"
        "<url>https://github.com/acme/prop</url></project>",
}


@pytest.fixture
def poms(monkeypatch):
    monkeypatch.setattr(repoadv, "_pom_text", lambda g, a, v: POMS[(g, a, v)])


def test_maven_scm_from_a_same_family_parent(poms):
    assert repoadv.parse_github(repoadv._maven_repo("io.netty:netty-codec-http", "4.1.100.Final")) == ("netty", "netty")


def test_maven_own_scm_stops_the_walk_before_an_org_parent(poms):
    # log4j's own scm is gitbox: not GitHub, and the Apache parent's repository is not log4j's
    assert repoadv._maven_repo("org.apache.logging.log4j:log4j-core", "2.17.0") == ""


def test_maven_never_inherits_another_groups_parent(poms):
    assert repoadv._maven_repo("com.example:child", "1.0") == ""


def test_maven_skips_unresolved_properties_and_uses_the_project_url(poms):
    assert repoadv.parse_github(repoadv._maven_repo("com.example:prop", "1.0")) == ("acme", "prop")


def test_maven_resolver_is_registered():
    assert repoadv._RESOLVERS["Maven"] is repoadv._maven_repo


# --- cursor pagination ------------------------------------------------------------------------

def test_get_all_follows_the_link_cursor_on_the_api_host_only(tmp_path, monkeypatch):
    monkeypatch.setenv("SSVC_GITHUB_CACHE", str(tmp_path))
    monkeypatch.setattr(github, "cache_root", lambda: tmp_path)
    base = f"{github.API}/repos/o/r/security-advisories?per_page=100&state=published"
    pages = {
        base: ([{"ghsa_id": "A"}], f'<{github.API}/repos/o/r/security-advisories?after=c1>; rel="next"'),
        f"{github.API}/repos/o/r/security-advisories?after=c1": ([{"ghsa_id": "B"}], '<https://evil.example/x>; rel="next"'),
    }
    seen = []

    def http(url, etag):
        seen.append(url)
        data, link = pages[url]
        return 200, json.dumps(data).encode(), {"Link": link}
    monkeypatch.setattr(github, "_http", http)
    got = github.get_all(["repos", "o", "r", "security-advisories"], {"state": "published", "per_page": 100})
    assert [a["ghsa_id"] for a in got] == ["A", "B"] and len(seen) == 2      # stops at the off-host cursor
    assert [a["ghsa_id"] for a in github.get_all(["repos", "o", "r", "security-advisories"],
                                                 {"state": "published", "per_page": 100}, offline=True)] == ["A", "B"]

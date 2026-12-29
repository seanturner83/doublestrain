"""Runtimes: the app's Ruby, PHP and Java read from Dockerfiles and version files, and sshd in an
Alpine image, matched against curated runtime advisories (Ruby2Shell, Java4Shell, PHP's November
and October releases, SSHole); the default-reachable rules; and the two guards (no package
source fetched for a runtime; a runtime not_reachable never settles)."""
import pytest

from doublestrain import osv, pkgsrc, runtimes
from doublestrain.judges.usage import nr_held


def lock(*gems, dev=()):
    specs = "".join(f"    {g} (1.0)\n" for g in (*gems, *dev))
    deps = "".join(f"  {g}\n" for g in (*gems, *dev))
    return f"GEM\n  remote: https://rubygems.org/\n  specs:\n{specs}\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n{deps}"


def app(tmp_path, files, gems=("rails",), dev=()):
    (tmp_path / "Gemfile.lock").write_text(lock(*gems, dev=dev))
    g = "source 'https://rubygems.org'\n" + "".join(f"gem '{x}'\n" for x in gems)
    if dev:
        g += "group :development, :test do\n" + "".join(f"  gem '{x}'\n" for x in dev) + "end\n"
    (tmp_path / "Gemfile").write_text(g)
    for p, text in files.items():
        (tmp_path / p).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / p).write_text(text)
    return tmp_path


R2S = next(a for a in runtimes._advisories() if a["name"] == "Ruby2Shell")


@pytest.mark.parametrize("files, want", [
    ({"Dockerfile": "FROM ruby:3.2.2-slim\n"}, ("3.2.2", True, "Dockerfile: FROM ruby:3.2.2-slim")),
    # a build arg with no default: chosen at build time, so the version file speaks
    ({"Dockerfile": "ARG RUBY_VERSION\nFROM ruby:$RUBY_VERSION-slim-bullseye\n", ".ruby-version": "3.3.5\n"},
     ("3.3.5", True, ".ruby-version: 3.3.5")),
    ({"Dockerfile": "ARG V=3.4.2\nFROM ruby:${V}-alpine AS base\nFROM base AS prod\n"},
     ("3.4.2", True, "Dockerfile: FROM ruby:3.4.2-alpine")),
    # an image that builds Ruby from a source tarball (Danbooru)
    ({"Dockerfile": 'ARG RUBY_URL="https://cache.ruby-lang.org/pub/ruby/3.3/ruby-3.3.2.tar.gz"\nFROM ubuntu:24.04\n'},
     ("3.3.2", True, 'Dockerfile: RUBY_URL=https://cache.ruby-lang.org/pub/ruby/3.3/ruby-3.3.2.tar.gz')),
    # a versionless image tag runs whatever was latest, not a stale .ruby-version
    ({"Dockerfile": "FROM ruby:alpine3.17\n", ".ruby-version": "3.1.0\n"}, ("", False, "Dockerfile: FROM ruby:alpine3.17")),
    ({"Dockerfile": "FROM ghcr.io/acme/ruby-jemalloc:3.2.2-slim AS ruby\nFROM node:20\n"},
     ("3.2.2", True, "Dockerfile: FROM ghcr.io/acme/ruby-jemalloc:3.2.2-slim")),
    # dev images and devcontainers don't run in production; a library's nested image ranks last
    ({"Dockerfile.dev": "FROM ruby:3.4.1\n", ".devcontainer/Dockerfile": "FROM ruby:3.4.1\n",
      "lib/x/Dockerfile": "FROM ruby:3.4.1\n", "Dockerfile": "FROM ruby:3.3\n"}, ("3.3", False, "Dockerfile: FROM ruby:3.3")),
    ({".tool-versions": "nodejs 20.1.0\nruby 3.2.4\n"}, ("3.2.4", True, ".tool-versions: ruby 3.2.4")),
])
def test_detects_the_production_ruby(tmp_path, files, want):
    rt = runtimes.ruby(app(tmp_path, files))
    assert (rt.version, rt.exact, rt.source) == want


def test_gemfile_lock_and_gemfile_pins(tmp_path):
    repo = app(tmp_path, {"Gemfile": "ruby '~> 3.3.2'\n"})
    (repo / "Gemfile.lock").write_text(lock("rails") + "\nRUBY VERSION\n   ruby 3.3.2p78\n")
    assert runtimes.ruby(repo).version == "3.3.2"          # a range in the Gemfile is not a pin
    assert runtimes.ruby(tmp_path / "nope") is None


@pytest.mark.parametrize("version, exact, hit, note", [
    ("3.2.2", True, True, "no fixed 3.2 release"),
    ("3.3.5", True, True, ""),
    ("3.3.14", True, False, ""),
    ("3.4.13", True, False, ""),
    ("4.0.9", True, True, ""),
    ("2.3.8", True, False, ""),
    ("3.3", False, True, "built after 2026-11-18 from 3.3.14"),
    ("3.2", False, True, "no fixed release on this line"),
    ("", False, True, "not pinned"),
])
def test_ruby2shell_ranges(version, exact, hit, note):
    got, fixed, why = runtimes.affected(R2S, runtimes.Runtime("ruby", version, exact, "x"))
    assert got == hit and (note in why if hit else not fixed)
    if hit:
        assert fixed == ["3.3.14", "3.4.13", "4.0.10"]


def recs(repo):
    return runtimes.records(repo, "x", deps=osv.find_deps(repo)[0])


def test_default_rails_is_reachable_by_rule_and_a_plain_ruby_app_is_left_to_the_judges(tmp_path):
    (tmp_path / "a").mkdir(), (tmp_path / "b").mkdir(), (tmp_path / "c").mkdir()
    rails = recs(app(tmp_path / "a", {"Dockerfile": "FROM ruby:3.2.2\n"}))
    assert len(rails) == 1
    f = rails[0]["facts"]
    assert (f["package"], f["ecosystem"], f["reachability"], f["reach_source"]) == ("ruby", "runtime", "reachable", "runtime-rule")
    assert f["advisories"][0] == ["CVE-2026-132825"] and "no fixed 3.2 release" in f["advisory_summary"]
    # sinatra only in the test group: not a production framework
    plain = recs(app(tmp_path / "b", {"Dockerfile": "FROM ruby:3.3.1\n"}, gems=("sidekiq",), dev=("sinatra",)))
    assert "reachability" not in plain[0]["facts"] and "upcase" in plain[0]["facts"]["vuln_symbols"]
    assert recs(app(tmp_path / "c", {"Dockerfile": "FROM ruby:3.4.13\n"})) == []


def test_runtime_rows_never_fetch_a_package_and_never_settle_not_reachable(tmp_path, monkeypatch):
    app(tmp_path, {})
    monkeypatch.setattr(pkgsrc, "fetch_rubygems", lambda *a: pytest.fail("fetched a gem named ruby"))
    assert pkgsrc.for_query(tmp_path, "ruby", "3.2.2", ecosystem="runtime") == ([], [])
    monkeypatch.setenv("SSVC_NR_UNMEASURED", "")
    assert nr_held("runtime") and not nr_held("npm")


def by_name(rs):
    return {r["facts"]["advisories"][0][0]: r["facts"] for r in rs}


@pytest.mark.parametrize("base, want", [
    ("php:8.3-fpm-alpine", ("8.3", False, "fpm")),
    ("php:8.1-apache-bullseye", ("8.1", False, "apache")),
    ("php:8.4.0RC4-apache", ("8.4.0", True, "apache")),
    ("php:8.2.36", ("8.2.36", True, "cli")),
    ("dunglas/frankenphp:1.8-builder-php8.3", ("8.3", False, "frankenphp")),
    ("bitnami/php-fpm:8.3.12", ("8.3.12", True, "fpm")),
    ("eclipse-temurin:17-jre", ("17", False, "")),
    ("eclipse-temurin:21.0.5_11-jdk-alpine", ("21.0.5", True, "")),
    ("azul/zulu-openjdk-alpine:21.0.6-jre-headless", ("21.0.6", True, "")),
    ("ibm-semeru-runtimes:open-21-jre", ("21", False, "openj9")),
    ("tomcat:9-jdk21", ("21", False, "")),
    ("tomcat:10.1-jre17-temurin", ("17", False, "")),
    ("gradle:8.14-jdk21", ("21", False, "")),
    ("gcr.io/distroless/java17-debian12", ("17", False, "")),
    ("registry.access.redhat.com/ubi9/openjdk-21-runtime", ("21", False, "")),
])
def test_image_names(base, want):
    rt = "php" if "php" in base else "java"
    assert runtimes.image_runtime(rt, base) == want
    assert runtimes.image_runtime("ruby", base) is None


def test_php_sapi_and_releases(tmp_path):
    (tmp_path / "a").mkdir(), (tmp_path / "b").mkdir(), (tmp_path / "c").mkdir()
    def php(d, files):
        (d / "composer.json").write_text('{"require": {"php": "^8.2"}, "config": {"platform": {"php": "8.2.0"}}}')
        for p, t in files.items():
            (d / p).write_text(t)
        return d
    fpm = by_name(recs(php(tmp_path / "a", {"Dockerfile": "FROM php:8.3-fpm-alpine\n"})))
    assert set(fpm) == {"CVE-2026-129289", "CVE-2026-115560", "CVE-2026-109618"}
    assert "built after 2026-11-19 from 8.3.37" in fpm["CVE-2026-129289"]["advisory_summary"]
    # mod_php: the FPM smuggling bug isn't in it; 8.3.36 already has October's fix
    apache = by_name(recs(php(tmp_path / "b", {"Dockerfile": "FROM php:8.3.36-apache\n"})))
    assert set(apache) == {"CVE-2026-115560"}
    # no image: composer's platform is a floating line, not a pin
    rt = runtimes.language(php(tmp_path / "c", {}), "php")
    assert (rt.version, rt.exact, rt.variant) == ("8.2", False, "")


def test_java_lines_and_the_java_jwt_rule(tmp_path):
    a = runtimes._advisories()[1]
    assert a["name"] == "Java4Shell"
    for v, exact, hit in [("17.0.5", True, False), ("17.0.6", True, True), ("17.0.21.1", True, False),
                          ("21.0.13", True, True), ("11", False, False), ("8", False, False),
                          ("18", False, True), ("21", False, True), ("25.0.5.1", True, False)]:
        assert runtimes.affected(a, runtimes.Runtime("java", v, exact, "x"))[0] is hit, v
    (tmp_path / "pom.xml").write_text("<project><properties><maven.compiler.release>21</maven.compiler.release></properties></project>")
    rt = runtimes.language(tmp_path, "java")
    assert (rt.version, rt.exact) == ("21", False) and "build target" in rt.source
    jwt = [osv.Dep("com.auth0:java-jwt", "4.4.0", "Maven")]
    r = runtimes.records(tmp_path, "x", deps=jwt)
    assert [x["facts"]["reach_source"] for x in r] == ["runtime-rule"] and "AVX-512" in r[0]["facts"]["advisory_summary"]
    # an OpenJ9 image (IBM Semeru) has no HotSpot intrinsic
    assert not runtimes.affected(a, runtimes.Runtime("java", "21", False, "x", variant="openj9"))[0]
    dev_only = [osv.Dep("com.auth0:java-jwt", "4.4.0", "Maven", dev=True)]
    assert "reachability" not in runtimes.records(tmp_path, "x", deps=dev_only)[0]["facts"]


@pytest.mark.parametrize("dockerfile, conf, branch, rule", [
    # Gitea's shape: the git account's password is disabled ("*"), no account has a hash
    ('FROM alpine:3.22\nRUN apk --no-cache add bash openssh git && echo "git:*" | chpasswd -e\n', "", "3.22", False),
    ('FROM alpine:3.20\nRUN apk add --no-cache openssh-server && echo "app:s3cret" | chpasswd\n', "", "3.20", True),
    ('FROM alpine:3.20\nRUN apk add openssh-server && echo "app:s3cret" | chpasswd\n', "PasswordAuthentication no\n", "3.20", False),
    # a commented line turns nothing off; a sed that writes it does
    ('FROM alpine:3.20\nRUN apk add openssh-server && echo "a:b" | chpasswd\n', "#PasswordAuthentication no\n", "3.20", True),
    ("FROM alpine:3.20\nRUN apk add openssh-server && echo 'a:b' | chpasswd && sed -i 's/^#PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config\n",
     "", "3.20", False),
    ('FROM php:8.3-fpm-alpine3.15\nRUN apk add openssh && echo "a:b" | chpasswd\n', "", "3.15", True),
])
def test_sshole_in_alpine_images(tmp_path, dockerfile, conf, branch, rule):
    (tmp_path / "Dockerfile").write_text(dockerfile)
    if conf:
        (tmp_path / "sshd_config").write_text(conf)
    rt = runtimes.openssh(tmp_path)
    assert rt.version == branch
    r = by_name(runtimes.records(tmp_path, "x"))["CVE-2026-123158"]
    assert (r.get("reach_source") == "runtime-rule") is rule
    if branch == "3.15":
        assert "no fixed openssh package" in r["runtime"]["note"]


def test_no_sshole_without_musl_or_sshd(tmp_path):
    (tmp_path / "a").mkdir(), (tmp_path / "b").mkdir(), (tmp_path / "c").mkdir()
    (tmp_path / "a/Dockerfile").write_text("FROM debian:12\nRUN apt-get install -y openssh-server\n")
    (tmp_path / "b/Dockerfile").write_text("FROM alpine:3.20\nRUN apk add openssh-client\n")
    (tmp_path / "c/Dockerfile").write_text("FROM cgr.dev/chainguard/wolfi-base\nRUN apk add openssh-server\n")
    assert [runtimes.openssh(tmp_path / d) for d in "abc"] == [None, None, None]

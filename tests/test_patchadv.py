"""Provisional advisories from fix commits (patchadv.py): skip rules, cache, floor, trigger gating,
and the record shape. Offline: GitHub and the model call are patched."""
import pytest

from doublestrain import github, patchadv
from doublestrain.osv import Dep

SHA_FIX, SHA_FEAT, SHA_TEST, SHA_BUMP = "a" * 40, "b" * 40, "c" * 40, "d" * 40
COMMITS = {
    SHA_FIX: {"sha": SHA_FIX, "message": "Strip internal cookie headers from edge responses",
              "files": [{"filename": "packages/next/src/server/web/adapter.ts", "status": "modified", "additions": 4,
                         "deletions": 1, "patch": "@@ -1 +1 @@\n-x\n+y", "patch_truncated": False},
                        {"filename": "test/e2e/edge-set-cookie/index.test.ts", "status": "added", "additions": 30,
                         "deletions": 0, "patch": "+test", "patch_truncated": False}]},
    SHA_FEAT: {"sha": SHA_FEAT, "message": "Add a new option", "files": [
        {"filename": "packages/next/src/build/index.ts", "status": "modified", "additions": 9, "deletions": 0,
         "patch": "+opt", "patch_truncated": False}]},
    SHA_TEST: {"sha": SHA_TEST, "message": "[test] fix flaky e2e", "files": [
        {"filename": "test/e2e/a/b.test.ts", "status": "modified", "additions": 1, "deletions": 1, "patch": "", "patch_truncated": False}]},
    SHA_BUMP: {"sha": SHA_BUMP, "message": "v16.4.5\n", "files": [
        {"filename": "packages/next/package.json", "status": "modified", "additions": 1, "deletions": 1, "patch": "", "patch_truncated": False}]},
}
ANSWERS = {SHA_FIX: {"is_security_fix": True, "confidence": 0.9, "title": "HttpOnly cookie exposure on Edge",
                     "component": "edge adapter", "vulnerable_symbols": ["adapter"],
                     "conditions": "Edge route handlers or middleware that set HttpOnly cookies.", "impact": "cookie disclosure"},
           SHA_FEAT: {"is_security_fix": True, "confidence": 0.4, "title": "maybe", "component": "build",
                      "vulnerable_symbols": [], "conditions": "", "impact": ""}}


@pytest.fixture
def gh(tmp_path, monkeypatch):
    monkeypatch.setenv("SSVC_FEED_CACHE", str(tmp_path))
    monkeypatch.delenv("SSVC_PATCH_WATCH", raising=False)
    asked = []
    monkeypatch.setattr(github, "commit", lambda o, r, sha, offline=False: dict(COMMITS[sha]))
    monkeypatch.setattr(github, "compare", lambda o, r, b, h, max_commits=60, offline=False:
                        {"commits": [{"sha": s} for s in COMMITS], "truncated": False})
    tags = {"v16.4.4", "v16.4.5"}
    notes = {"v16.4.5": ""}

    def get(seg, params=None, **k):
        if seg[3:6] == ["git", "ref", "tags"]:              # repos/<owner>/<repo>/git/ref/tags/<tag>
            return {"ref": seg[6]} if seg[6] in tags else None
        if seg[3:5] == ["releases", "tags"]:
            return {"body": notes.get(seg[5], "")}
        return None
    monkeypatch.setattr(github, "get", get)

    import doublestrain.judges.claude_code as cc

    def run_claude(binary, prompt, system, schema, **k):
        sha = next(s for s in COMMITS if s in prompt)
        asked.append(sha)
        assert "UNTRUSTED" in system and "untrusted" in prompt
        return ANSWERS[sha], {"total_cost_usd": 0.01}, 1.0
    monkeypatch.setattr(cc, "run_claude", run_claude)
    monkeypatch.setattr(cc, "_bin", lambda: "claude")
    return {"asked": asked, "notes": notes}


def test_findings_skip_bumps_and_test_only_commits_and_cache(gh):
    fs = {f.sha: f for f in patchadv.findings("vercel", "next.js", "v16.4.4", "v16.4.5")}
    assert fs[SHA_TEST].skipped and fs[SHA_BUMP].skipped and not fs[SHA_TEST].is_security_fix
    assert fs[SHA_FIX].is_security_fix and fs[SHA_FIX].conditions.startswith("Edge route handlers")
    assert sorted(gh["asked"]) == sorted([SHA_FIX, SHA_FEAT])          # skipped commits never reach the model
    patchadv.findings("vercel", "next.js", "v16.4.4", "v16.4.5")
    assert len(gh["asked"]) == 2                                         # cached per sha


def test_provisional_needs_a_trigger_and_respects_tier1(gh, monkeypatch):
    dep = Dep("next", "16.4.4", "npm")
    assert patchadv.provisional(dep, "16.4.5", "vercel", "next.js", covered_by_tier1=False) == []   # no trigger
    gh["notes"]["v16.4.5"] = "This release contains security fixes."
    got = patchadv.provisional(dep, "16.4.5", "vercel", "next.js", covered_by_tier1=False)
    assert [a.ids for a in got] == [[f"PRE-next-16.4.5-{SHA_FIX[:7]}"]]   # the 0.4 answer is under the floor
    a = got[0]
    assert a.origin == "patch-provisional" and a.fixed == ["16.4.5"] and a.version == "16.4.4"
    assert a.severity == "" and a.functions == ["adapter"] and "tier 2" in a.summary and "unreviewed" in a.details
    # the repository advisories already cover this release: tier 1 wins, no provisional rows
    assert patchadv.provisional(dep, "16.4.5", "vercel", "next.js", covered_by_tier1=True) == []
    monkeypatch.setenv("SSVC_PATCH_WATCH", "next")                       # tier 3: watched, no announcement needed
    gh["notes"]["v16.4.5"] = ""
    got = patchadv.provisional(dep, "16.4.5", "vercel", "next.js", covered_by_tier1=False)
    assert got and "tier 3" in got[0].summary


def test_security_bump_is_decided_from_advisory_data(monkeypatch):
    """next 16.4.1 'Bump sharp': the diff is a version number; the fix is in sharp."""
    from doublestrain import osv, repoadv
    from doublestrain.osv import Advisory
    c = {"sha": "e" * 40, "message": "[next/image] Bump `sharp` (#234)", "files": [
        {"filename": "packages/next/package.json", "status": "modified", "additions": 1, "deletions": 1,
         "patch": '@@ -131,7 +131,7 @@\n-    "sharp": "^0.35.4"\n+    "sharp": "^0.35.5"', "patch_truncated": False}]}
    adv = Advisory(ids=["CVE-2026-114111", "GHSA-wq5f-xc86-pv6w"], package="sharp", version="0.35.4", ecosystem="npm",
                   summary="Vulnerability in librsvg dependency CVE-2026-96889", severity="HIGH")
    monkeypatch.setattr(osv, "advisories", lambda deps, offline=False: [adv] if deps[0].version == "0.35.4" else [])
    monkeypatch.setattr(repoadv, "advisories", lambda deps, known=(), offline=False: [])
    f = patchadv.bump_finding(c)
    assert f.is_security_fix and f.confidence == 0.95 and f.component == "sharp"
    assert "0.35.4 -> 0.35.5" in f.title and "GHSA-wq5f-xc86-pv6w" in f.title and "librsvg" in f.conditions
    # a bump that fixes nothing is not a security bump
    monkeypatch.setattr(osv, "advisories", lambda deps, offline=False: [])
    assert patchadv.bump_finding(c) is None


def test_newer_versions_probe_the_line_and_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("SSVC_FEED_CACHE", str(tmp_path))
    exists = {"16.4.3", "16.4.4", "16.4.5", "16.4.9"}          # 16.4.9 is past two misses: never probed
    probed = []
    monkeypatch.setattr(patchadv, "_exists", lambda dep, v: (probed.append(v), v in exists)[1])
    dep = Dep("next", "16.4.2", "npm")
    assert patchadv.newer_versions(dep) == ["16.4.3", "16.4.4", "16.4.5"]
    assert probed == ["16.4.3", "16.4.4", "16.4.5", "16.4.6", "16.4.7"]
    assert patchadv.newer_versions(dep) == ["16.4.3", "16.4.4", "16.4.5"] and len(probed) == 5   # cached
    assert patchadv.newer_versions(Dep("next", "16.5.0-canary.3", "npm")) == []                   # not x.y.z


def test_scan_patch_first_picks_direct_deps_chains_releases_and_lets_tier1_win(tmp_path, monkeypatch):
    from doublestrain import repoadv
    from doublestrain.osv import Advisory
    monkeypatch.setenv("SSVC_FEED_CACHE", str(tmp_path))
    calls = []
    monkeypatch.setattr(patchadv, "newer_versions", lambda d, offline=False: ["16.4.3", "16.4.4", "16.4.5"])
    monkeypatch.setattr(repoadv, "repo_for", lambda d, cache, offline=False: ("vercel", "next.js"))
    adv = {"ghsa_id": "GHSA-mfr8-8qww-v76h", "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "next"},
           "vulnerable_version_range": ">= 16.3.0, <= 16.4.4", "patched_versions": "16.4.5"}]}
    monkeypatch.setattr(repoadv, "list_advisories", lambda o, r, offline=False: [adv])

    def provisional(d, rel, o, r, *, covered_by_tier1, since=None, pkg_dir="", offline=False):
        calls.append((d.name, since, rel, covered_by_tier1))
        return [] if covered_by_tier1 else [Advisory(ids=[f"PRE-{d.name}-{rel}-abc1234"], package=d.name,
                                                     version=d.version, ecosystem=d.ecosystem, origin="patch-provisional")]
    monkeypatch.setattr(patchadv, "provisional", provisional)
    deps = [Dep("next", "16.4.2", "npm", direct=True), Dep("vitest", "4.0.0", "npm", direct=True, dev=True),
            Dep("undici", "8.0.0", "npm")]
    monkeypatch.delenv("SSVC_PATCH_FIRST", raising=False)
    assert patchadv.advisories(deps) == []                                       # opt-in only
    monkeypatch.setenv("SSVC_PATCH_FIRST", "1")
    got = patchadv.advisories(deps)
    assert calls == [("next", "16.4.2", "16.4.3", False), ("next", "16.4.3", "16.4.4", False),
                     ("next", "16.4.4", "16.4.5", True)]                         # dev and transitive deps skipped
    assert [a.ids[0] for a in got] == ["PRE-next-16.4.3-abc1234", "PRE-next-16.4.4-abc1234"]
    calls.clear()
    monkeypatch.setenv("SSVC_PATCH_WATCH", "undici")                             # watched: transitive too
    patchadv.advisories(deps)
    assert ("undici", "8.0.0", "16.4.3", False) in calls


def test_monorepo_fix_commits_attach_only_to_the_package_they_change():
    """umami installs @prisma/client (packages/client); prisma 7.10.1's security bumps changed
    packages/adapter-mariadb, packages/config and packages/cli, so none of them is about it."""
    bump = patchadv.Finding("f" * 40, "bump deepmerge-ts and mariadb", True, 0.95,
                            paths=["packages/adapter-mariadb/package.json", "packages/config/package.json", "pnpm-lock.yaml"])
    client_fix = patchadv.Finding("9" * 40, "fix", True, 0.9, paths=["packages/client/src/runtime/x.ts"])
    assert not patchadv.in_package(bump, "packages/client")
    assert patchadv.in_package(client_fix, "packages/client")
    assert patchadv.in_package(bump, "")                       # no recorded directory: can't scope, keep it
    assert not patchadv.in_package(client_fix, "packages/cli")  # prefix match is per directory, not per string


def test_in_package_keeps_shared_code_outside_the_packages_dir():
    """Next.js 16.2.6: the middleware-bypass fix touched only crates/ (Turbopack ships inside next)."""
    turbo = patchadv.Finding("a" * 40, "Turbopack middleware matcher", True, 0.9,
                             paths=["crates/next-api/src/middleware.rs", "test/e2e/middleware-matcher/index.test.ts"])
    assert patchadv.in_package(turbo, "packages/next")
    meta = patchadv.Finding("b" * 40, "ci", True, 0.9, paths=["pnpm-lock.yaml", ".github/workflows/ci.yml", ".changeset/x.md"])
    assert not patchadv.in_package(meta, "packages/next")
    sibling_and_root = patchadv.Finding("c" * 40, "x", True, 0.9, paths=["packages/create-next-app/index.ts", "package.json"])
    assert not patchadv.in_package(sibling_and_root, "packages/next")
    templates = patchadv.Finding("d" * 40, "bump React in templates", True, 0.9, paths=[      # next 16.0.8
        "examples/reproduction-template/package.json", "packages/create-next-app/templates/index.ts",
        "run-tests.js", "test/e2e/next-test/first-time-setup-js/package.json"])
    assert not patchadv.in_package(templates, "packages/next")


def test_bump_counts_only_runtime_dependencies_of_the_manifest(monkeypatch):
    """mui 7.3.8 / bson 7.3.3: tooling and devDependency bumps (pnpm, webpack, uuid) don't reach users."""
    import base64, json as _json
    from doublestrain import osv, repoadv
    from doublestrain.osv import Advisory
    c = {"sha": "e" * 40, "message": "chore: update dependencies", "files": [
        {"filename": "package.json", "status": "modified", "additions": 1, "deletions": 1,
         "patch": '-    "uuid": "^13.0.0"\n+    "uuid": "^14.0.2"', "patch_truncated": False}]}
    adv = Advisory(ids=["CVE-2026-41907"], package="uuid", version="13.0.0", ecosystem="npm", summary="uuid bug")
    monkeypatch.setattr(osv, "advisories", lambda deps, offline=False: [adv] if deps[0].version == "13.0.0" else [])
    monkeypatch.setattr(repoadv, "advisories", lambda deps, known=(), offline=False: [])
    manifest = {"name": "bson", "devDependencies": {"uuid": "^14.0.2"}}
    monkeypatch.setattr(github, "get", lambda seg, params=None, **k: {"encoding": "base64", "size": 100,
                        "content": base64.b64encode(_json.dumps(manifest).encode()).decode()})
    assert patchadv.bump_finding(c, owner_repo=("mongodb", "js-bson")) is None       # dev-only: not a user-facing fix
    manifest = {"name": "bson", "dependencies": {"uuid": "^14.0.2"}}
    f = patchadv.bump_finding(c, owner_repo=("mongodb", "js-bson"))
    assert f and f.paths == ["package.json"] and "uuid 13.0.0 -> 14.0.2" in f.title


def test_a_bump_counts_only_in_the_shipped_manifest():
    """vite 7.1.6 / 8.0.4 / 8.1.5 (held-out replay): axios, lodash, phoenix bumped in playground/ test apps."""
    bump = lambda *p: patchadv.Finding("e" * 40, "bump", True, 0.95, paths=list(p), kind="bump")  # noqa: E731
    assert not patchadv.in_package(bump("playground/optimize-deps/package.json"), "packages/vite")
    assert patchadv.in_package(bump("packages/vite/package.json"), "packages/vite")           # vite 8.0.3 picomatch
    assert patchadv.in_package(bump("package.json"), "")                                        # layout unknown: kept
    assert patchadv.in_package(bump("python/pkg/pyproject.toml"), "")                           # ... even in a subdir
    assert not patchadv.in_package(bump("examples/app/package.json"), "")                       # never ships
    code = patchadv.Finding("f" * 40, "fix", True, 0.9, paths=["playground/x/main.ts"])
    assert not patchadv.in_package(code, "packages/vite")                                       # playground never ships

"""The Dependabot drain (drain.py): alerts and PRs -> records -> the scan pipeline -> PR actions.
Offline: GitHub is the fixtures under tests/fixtures/drain (alerts, pull requests, repo
permissions), served through github._http, so the client's own paging and cache run too."""
import base64
import json
import shutil
from pathlib import Path

import pytest

from doublestrain import drain, github, osv
from doublestrain.judges import JudgeResult, Verdict
from doublestrain.report import render
from doublestrain.sweep import ExposureMap, candidate_from_record

FIX = Path(__file__).parent / "fixtures" / "drain"
ORG = "example-org"
SHOP, BILLING = f"{ORG}/shop", f"{ORG}/billing"


class FakeGitHub:
    """api.github.com for one organisation: GETs from the fixtures, writes recorded."""

    def __init__(self, push=True):
        self.alerts = json.loads((FIX / "org_alerts.json").read_text())
        self.pulls = json.loads((FIX / "shop_pulls.json").read_text())
        self.repo = json.loads((FIX / ("repo_push.json" if push else "repo_readonly.json")).read_text())
        self.comments = {}                # PR number -> [{"id", "body"}]
        self.sent, self.gets = [], []

    def get(self, url, etag=None):
        path, _, query = url.removeprefix(github.API).partition("?")
        self.gets.append(path)
        if path == f"/orgs/{ORG}/dependabot/alerts":
            assert "state=open" in query
            if "after=" not in query:     # two pages, to exercise the cursor
                return self._ok(self.alerts[:3], {"Link": f'<{github.API}{path}?after=c1&per_page=100&state=open>; rel="next"'})
            return self._ok(self.alerts[3:])
        if path == f"/repos/{SHOP}/dependabot/alerts":
            return self._ok([{k: v for k, v in a.items() if k != "repository"} for a in self.alerts
                             if a["repository"]["name"] == "shop"])
        if path == f"/repos/{SHOP}/pulls":
            return self._ok(self.pulls)
        if path == f"/repos/{BILLING}/pulls":
            return self._ok([])
        if path in (f"/repos/{SHOP}", f"/repos/{BILLING}"):
            return self._ok(self.repo)
        if path == f"/repos/{BILLING}/contents/package-lock.json":
            data = (FIX / "billing_package-lock.json").read_bytes()
            return self._ok({"type": "file", "encoding": "base64", "size": len(data), "sha": "a" * 40,
                             "content": base64.encodebytes(data).decode()})
        if path.startswith(f"/repos/{SHOP}/issues/") and path.endswith("/comments"):
            return self._ok(self.comments.get(int(path.split("/")[5]), []))
        return 404, b"{}", {}

    @staticmethod
    def _ok(data, headers=None):
        return 200, json.dumps(data).encode(), headers or {}

    def send(self, method, url, payload):
        self.sent.append((method, url.removeprefix(github.API), payload))
        return 201, b"{}"


class FakeJudge:
    """Answers by CVE; anything else is unsure."""
    name = "claude"

    def __init__(self, answers):
        self.answers, self.asked = answers, []

    def judge(self, q):
        self.asked.append((q.repo_path, q.dependency, q.cve))
        verdict, conf = self.answers.get(q.cve, (Verdict.UNSURE, 0.3))
        return JudgeResult(verdict, conf, "claude", rationale=f"read {q.dependency} for {q.cve}; cc @maintainer",
                           evidence=["index.js:2", "GITHUB_TOKEN=ghp_" + "a" * 36])


NOT_REACHABLE = {"CVE-2021-23337": (Verdict.NOT_REACHABLE, 0.9), "CVE-2020-28500": (Verdict.NOT_REACHABLE, 0.85),
                 "CVE-2025-24010": (Verdict.REACHABLE, 0.8)}


@pytest.fixture
def gh(tmp_path, monkeypatch):
    fake = FakeGitHub()
    monkeypatch.setenv("SSVC_GITHUB_CACHE", str(tmp_path / "gh-cache"))
    monkeypatch.setenv("SSVC_DRAIN_CACHE", str(tmp_path / "manifests"))
    monkeypatch.setenv("SSVC_FEED_CACHE", str(tmp_path / "feeds"))
    monkeypatch.setenv("CACHE_DIR", str(tmp_path / "gvc"))
    monkeypatch.setattr(github, "token", lambda: "t" * 40)
    monkeypatch.setattr(github, "_http", lambda url, etag=None: fake.get(url, etag))
    monkeypatch.setattr(github, "_http_send", fake.send)
    monkeypatch.setattr(osv, "advisories", lambda deps, offline=False: [])        # OSV adds nothing: the alerts' own text
    from doublestrain.judges import malware
    monkeypatch.setattr(malware, "classify", lambda package, text: None)
    return fake


@pytest.fixture
def checkouts(tmp_path):
    shutil.copytree(FIX / "checkouts", tmp_path / "checkouts")
    return tmp_path / "checkouts"


def run(tmp_path, monkeypatch, capsys, *argv, answers=NOT_REACHABLE):
    """drain.main with a fake judge -> (exit code, stdout, stderr, rows, summary, judge)."""
    import doublestrain.judges as judges
    judge = FakeJudge(answers)
    monkeypatch.setattr(judges, "get_judge", lambda spec, **k: judge if spec != "null" else judges.NullJudge())
    out = tmp_path / "runs"
    shutil.rmtree(out, ignore_errors=True)        # run dirs are named to the second
    rc = drain.main([*argv, "--out", str(out), "--enrich", "cache-only", "--exposure-map", str(FIX / "exposure.tsv")])
    cap = capsys.readouterr()
    dirs = sorted(out.glob("drain-*")) if out.is_dir() else []
    rows = [json.loads(ln) for ln in (dirs[-1] / "results.jsonl").read_text().splitlines()] if dirs else []
    summary = json.loads((dirs[-1] / "summary.json").read_text()) if dirs else {}
    return rc, cap.out, cap.err, rows, summary, judge


def by_pkg(rows):
    return {r["package"]: r for r in rows}


# --- the exposure map ---------------------------------------------------------------

def test_monorepo_keys_longest_subdir_prefix_wins_then_the_bare_repo():
    em = ExposureMap({"shop": "mesh-only", "shop:apps": "sase-reachable",
                      "shop:apps/web": {"class": "public-internet", "prod_scope": "all"}})
    assert em.classify(SHOP, "apps/web/package-lock.json") == {"class": "public-internet", "prod_scope": "all", "key": "shop:apps/web"}
    assert em.classify(SHOP, "apps/web/src/deep/requirements.txt")["key"] == "shop:apps/web"
    assert em.classify(SHOP, "apps/docs/package-lock.json")["key"] == "shop:apps"
    assert em.classify(SHOP, "apps/website/package-lock.json")["key"] == "shop:apps"      # a directory prefix, not a string one
    assert em.classify(SHOP, "package-lock.json") == {"class": "mesh-only", "key": "shop"}
    assert em.classify("shop", "tools/x/go.mod")["class"] == "mesh-only"
    assert em.classify(f"{ORG}/other", "package-lock.json") is None


def test_a_subdir_miss_without_a_bare_repo_entry_is_a_miss_not_a_sibling():
    em = ExposureMap.load(FIX / "exposure.tsv")
    assert em.classify(SHOP, "apps/docs/package-lock.json") == {"class": "public-internet", "prod_scope": "all", "key": "shop:apps/docs"}
    assert em.classify(SHOP, "tools/scripts/package-lock.json") is None
    assert em.classify(SHOP, "requirements.txt") is None
    rec = {"kind": "keep", "pr": SHOP, "facts": {"package": "x", "manifest_path": "tools/scripts/package-lock.json"}}
    assert candidate_from_record(rec, em).exposure_class == "unknown"


def test_exposure_map_toml_and_owner_qualified_keys(tmp_path):
    p = tmp_path / "map.toml"
    p.write_text(f'billing = "mesh-only"\n"{ORG}/shop:apps/docs" = {{ exposure = "public-internet", prod_scope = "all" }}\n')
    em = ExposureMap.load(p)
    assert em.classify(SHOP, "apps/docs/package-lock.json")["prod_scope"] == "all"
    assert em.classify("another-org/shop", "apps/docs/package-lock.json") is None
    assert em.classify(BILLING, "package-lock.json")["class"] == "mesh-only"
    p.write_text('shop = { prod_scope = "all" }\n')
    with pytest.raises(ValueError, match="no exposure class"):
        ExposureMap.load(p)


# --- pull requests <-> alerts --------------------------------------------------------

def _bump(branch, title, body="", author=drain.DEPENDABOT):
    return drain.parse_pull(SHOP, {"number": 1, "author": author, "branch": branch, "title": title, "body": body, "url": ""})


def test_join_by_ecosystem_package_and_manifest_directory():
    b = _bump("dependabot/npm_and_yarn/apps/web/lodash-4.17.21", "Bump lodash from 4.17.20 to 4.17.21 in /apps/web",
              "Bumps [lodash](https://github.com/lodash/lodash) from 4.17.20 to 4.17.21.")
    assert (b.ecosystem, b.directory, b.packages) == ("npm", "apps/web", ["lodash"])
    assert drain.links(b, "npm", "lodash", {"apps/web"})
    assert not drain.links(b, "npm", "lodash", {"apps/docs"})            # same package, another app
    assert not drain.links(b, "npm", "lodash-es", {"apps/web"})
    assert not drain.links(b, "pip", "lodash", {"apps/web"})             # same name, another ecosystem


def test_join_reads_scoped_go_and_grouped_pull_requests():
    scoped = _bump("dependabot/npm_and_yarn/babel/traverse-7.23.2", "Bump @babel/traverse from 7.20.0 to 7.23.2",
                   "Bumps [@babel/traverse](https://github.com/babel/babel) from 7.20.0 to 7.23.2.")
    assert scoped.directory == "" and drain.links(scoped, "npm", "@babel/traverse", {""})
    go = _bump("dependabot/go_modules/services/api/golang.org/x/net-0.38.0", "Bump golang.org/x/net from 0.30.0 to 0.38.0 in /services/api",
               "Bumps [golang.org/x/net](https://github.com/golang/net) from 0.30.0 to 0.38.0.")
    assert drain.links(go, "go", "golang.org/x/net", {"services/api"}) and not drain.links(go, "go", "golang.org/x/net", {""})
    group = _bump("dependabot/pip/security-2f9a1c", "Bump the security group across 2 directories with 2 updates",
                  "Bumps the security group with 2 updates:\n\nUpdates `Django` from 4.2.1 to 4.2.16\nUpdates `pyyaml` from 5.4 to 6.0.1")
    assert group.directory is None and group.packages == ["Django", "pyyaml"]
    assert drain.links(group, "pip", "django", {"backend"}, only_dir=True)        # PEP 503 names; the only place it lives
    assert not drain.links(group, "pip", "django", {"backend"})                    # two directories hold it: no guess
    assert drain.links(group, "pip", "PyYAML", {""}, only_dir=True)


def test_join_ignores_lookalike_branches_and_other_authors():
    assert _bump("dependabot/npm_and_yarn/lodash-4.17.21", "Bump lodash", author="someone") is None
    assert _bump("dependabot/github_actions/actions/checkout-5", "Bump actions/checkout from 4 to 5") is None
    longer = _bump("dependabot/npm_and_yarn/foo-2-bar-1.0.0", "Bump foo-2-bar from 0.9.0 to 1.0.0",
                   "Bumps [foo-2-bar](https://github.com/x/y) from 0.9.0 to 1.0.0.")
    assert not drain.links(longer, "npm", "foo", {""})


# --- end to end ---------------------------------------------------------------------

def test_org_run_grades_through_the_scan_path_and_writes_a_scan_shaped_run(gh, checkouts, tmp_path, monkeypatch, capsys):
    rc, out, _err, rows, summary, judge = run(tmp_path, monkeypatch, capsys, "--org", ORG, "--checkouts", str(checkouts))
    assert rc == 0
    r = by_pkg(rows)
    assert set(r) == {"lodash", "vite", "requests", "minimist", "express"}
    run_dir = next((tmp_path / "runs").glob("drain-*"))
    assert {p.name for p in run_dir.iterdir()} >= {"results.jsonl", "digest.txt", "summary.json", "report.html", "sweep.jsonl"}

    # one record for the package version, carrying both alerts and every alias
    lo = r["lodash"]
    assert (lo["repo"], lo["manifest_path"], lo["version"]) == (SHOP, "apps/web/package-lock.json", "4.17.20")
    assert lo["alerts"] == [1, 2] and lo["alert_urls"][0].endswith("/security/dependabot/1")
    assert lo["ids"] == ["CVE-2020-28500", "CVE-2021-23337", "GHSA-29mw-wpgm-hmr9", "GHSA-35jh-r3h4-6jhm"]
    assert (lo["pr"], lo["pr_number"]) == (f"{SHOP}#10", 10) and lo["pr_url"].endswith("/pull/10")
    # each advisory judged on its own question, in the app's directory; both not reachable -> Track
    assert sorted(a for a in judge.asked if a[1] == "lodash") == [
        (str(checkouts / "shop/apps/web"), "lodash", "CVE-2020-28500"), (str(checkouts / "shop/apps/web"), "lodash", "CVE-2021-23337")]
    assert (lo["decision"], lo["reachability"], lo["reach_source"], lo["reach_confidence"]) == ("Track", "unreachable", "claude", 0.85)
    assert [p["reachability"] for p in lo["advisory_verdicts"]] == ["unreachable", "unreachable"]

    # dev scope from the alert, overridden for the app whose map entry says prod_scope=all
    assert (r["vite"]["dev"], r["vite"]["dev_source"], r["vite"]["decision"]) == (False, "exposure-map", "Attend")
    assert r["vite"]["pr_number"] == 11 and r["vite"]["reachability"] == "reachable"
    # no PR: the alert numbers are still on the row
    assert r["minimist"]["pr_number"] is None and r["minimist"]["alerts"] == [5] and r["minimist"]["pr"] == SHOP

    # the funnel, per repo
    f = summary["drain"]["funnel"]
    assert f[SHOP] == {"alerts": 5, "records": 4, "blind": 1, "map_miss": 2, "judged": 3, "reachable": 1, "not_reachable": 1,
                       "unresolved": 2, "dependabot_prs": 3, "prs_linked": 2, "Act": 0, "Attend": 1, "Track": 3}
    assert f[BILLING]["alerts"] == 1 and f[BILLING]["judged"] == 0
    assert "Per repo" in out and SHOP in out
    assert not gh.sent                                                    # nothing was asked for, nothing was changed


def test_map_misses_are_reported_grouped_by_repo_and_subdir(gh, checkouts, tmp_path, monkeypatch, capsys):
    _rc, out, _err, rows, summary, _judge = run(tmp_path, monkeypatch, capsys, "--org", ORG, "--checkouts", str(checkouts))
    assert summary["drain"]["map_misses"] == [{"repo": SHOP, "subdir": "", "key": "shop", "alerts": [4]},
                                              {"repo": SHOP, "subdir": "tools/scripts", "key": "shop:tools/scripts", "alerts": [5]}]
    assert by_pkg(rows)["minimist"]["exposure"] == "unknown" and by_pkg(rows)["lodash"]["exposure"] == "public-internet"
    assert "Not in the exposure map (2 alerts" in out and "shop:tools/scripts" in out
    tsv = next((tmp_path / "runs").glob("drain-*/map-misses.tsv")).read_text()
    assert "shop:tools/scripts\tunknown" in tsv and "\nshop\tunknown" in tsv
    assert ExposureMap.load(next((tmp_path / "runs").glob("drain-*/map-misses.tsv"))).classify(SHOP, "tools/scripts/x")


def test_unresolvable_lockfiles_are_a_blind_list_still_graded(gh, checkouts, tmp_path, monkeypatch, capsys):
    _rc, out, _err, rows, summary, judge = run(tmp_path, monkeypatch, capsys, "--org", ORG, "--checkouts", str(checkouts))
    assert summary["drain"]["blind"] == [{"repo": SHOP, "manifest_path": "requirements.txt", "package": "requests", "alerts": [4],
                                          "why": "requests has no pinned version in requirements.txt"}]
    req = by_pkg(rows)["requests"]
    assert req["version"] == "" and req["blind"] and req["judge"] is None and req["reachability"] == "unavailable"
    assert not any(a[1] == "requests" for a in judge.asked)
    assert "Blind (1:" in out and "requests has no pinned version" in out


def test_no_checkout_is_unavailable_never_not_reachable(gh, checkouts, tmp_path, monkeypatch, capsys):
    _rc, _out, _err, rows, summary, judge = run(tmp_path, monkeypatch, capsys, "--org", ORG, "--checkouts", str(checkouts))
    ex = by_pkg(rows)["express"]
    assert ex["version"] == "4.18.2"                                      # read from the manifest fetched through the API
    assert (ex["reachability"], ex["reach_source"], ex["judge"]) == ("unavailable", "", None)
    assert not any(a[1] == "express" for a in judge.asked)
    assert summary["drain"]["no_checkout"] == [BILLING]
    assert f"/repos/{BILLING}/contents/package-lock.json" in gh.gets
    # and with no checkouts at all no judge is consulted for anything
    _rc, _out, _err, rows, summary, judge = run(tmp_path, monkeypatch, capsys, "--repo", SHOP, "--no-fetch-manifests")
    assert not judge.asked and {r["reachability"] for r in rows} == {"unavailable"}
    assert all(r["blind"] for r in rows) and summary["judge"] == "null"


def test_one_reachable_advisory_makes_the_package_version_reachable(gh, checkouts, tmp_path, monkeypatch, capsys):
    answers = {**NOT_REACHABLE, "CVE-2020-28500": (Verdict.REACHABLE, 0.8)}
    _rc, _out, _err, rows, _s, _j = run(tmp_path, monkeypatch, capsys, "--repo", SHOP, "--checkouts", str(checkouts), answers=answers)
    lo = by_pkg(rows)["lodash"]
    assert (lo["reachability"], lo["decision"]) == ("reachable", "Attend")
    # and one left open leaves the whole row open: a not_reachable below its floor settles nothing
    answers = {**NOT_REACHABLE, "CVE-2020-28500": (Verdict.NOT_REACHABLE, 0.4)}
    _rc, _out, _err, rows, _s, _j = run(tmp_path, monkeypatch, capsys, "--repo", SHOP, "--checkouts", str(checkouts), answers=answers)
    assert (by_pkg(rows)["lodash"]["reachability"], by_pkg(rows)["lodash"]["decision"]) == ("unavailable", "Attend")


def test_prod_only_drops_development_alerts_unless_the_map_overrides(gh, checkouts, tmp_path, monkeypatch, capsys):
    for a in gh.alerts:
        if a["dependency"]["package"]["name"] == "minimist":
            a["dependency"]["scope"] = "development"
    _rc, out, _err, rows, summary, _j = run(tmp_path, monkeypatch, capsys, "--org", ORG, "--checkouts", str(checkouts), "--prod-only")
    assert "minimist" not in by_pkg(rows) and "vite" in by_pkg(rows)      # vite: prod_scope=all keeps it production
    assert summary["drain"]["dev_skipped"] == 1 and "1 development-only" in out


def test_a_production_dockerfile_decides_over_the_map(gh, checkouts, tmp_path, monkeypatch, capsys):
    (checkouts / "shop/apps/docs/Dockerfile").write_text("FROM node:22\nCOPY . .\nRUN npm ci --omit=dev\n")
    _rc, _out, _err, rows, _s, _j = run(tmp_path, monkeypatch, capsys, "--org", ORG, "--checkouts", str(checkouts))
    assert (by_pkg(rows)["vite"]["dev"], by_pkg(rows)["vite"]["dev_source"]) == (True, "image")


# --- pull-request actions -----------------------------------------------------------

def test_dry_run_prints_what_would_change_and_changes_nothing(gh, checkouts, tmp_path, monkeypatch, capsys):
    rc, out, _err, _rows, _s, _j = run(tmp_path, monkeypatch, capsys, "--org", ORG, "--checkouts", str(checkouts),
                                       "--apply", "labels", "--apply", "comments", "--apply", "close-track", "--dry-run")
    assert rc == 0 and not gh.sent
    assert f"[DRY-RUN] {SHOP}#10 [Track] label: +ssvc:track -ssvc:attend" in out
    assert f"[DRY-RUN] {SHOP}#11 [Attend] label: +ssvc:attend" in out
    assert f"[DRY-RUN] {SHOP}#10 [Track] comment: create or update" in out
    assert f"[DRY-RUN] {SHOP}#10 [Track] close: every package it bumps is Track on an accepted not_reachable" in out
    assert f"[DRY-RUN] {SHOP}#11 [Attend] keep-open: vite is Attend" in out
    assert f"{SHOP}#12" not in out and f"{SHOP}#13" not in out and f"{SHOP}#14" not in out
    actions = [json.loads(ln) for ln in next((tmp_path / "runs").glob("drain-*/actions.jsonl")).read_text().splitlines()]
    assert {a["result"] for a in actions} == {"dry-run"} and len(actions) == 6


def test_dry_run_with_a_read_only_token_previews_and_says_apply_would_be_refused(gh, checkouts, tmp_path, monkeypatch, capsys):
    gh.repo = json.loads((FIX / "repo_readonly.json").read_text())
    rc, out, _err, _rows, _s, _j = run(tmp_path, monkeypatch, capsys, "--org", ORG, "--checkouts", str(checkouts), "--dry-run")
    assert rc == 0 and not gh.sent
    assert f"--apply would be refused: no push permission on {SHOP}" in out and "[DRY-RUN]" in out


def test_apply_is_refused_without_push_permission_before_anything_runs(gh, checkouts, tmp_path, monkeypatch, capsys):
    gh.repo = json.loads((FIX / "repo_readonly.json").read_text())
    rc, _out, err, rows, _s, judge = run(tmp_path, monkeypatch, capsys, "--org", ORG, "--checkouts", str(checkouts), "--apply", "labels")
    assert rc == 2 and not gh.sent and not rows and not judge.asked
    assert f"--apply refused: the token has no push permission on {SHOP}" in err and "Nothing was changed" in err
    # the same token still grades when asked to change nothing
    rc, _out, _err, rows, _s, _j = run(tmp_path, monkeypatch, capsys, "--org", ORG, "--checkouts", str(checkouts))
    assert rc == 0 and len(rows) == 5 and not gh.sent


def test_apply_labels_comments_once_and_closes_only_accepted_not_reachable(gh, checkouts, tmp_path, monkeypatch, capsys):
    gh.comments[11] = [{"id": 900, "body": "unrelated"}, {"id": 901, "body": drain.MARKER + "\nold verdict"}]
    rc, _out, _err, _rows, _s, _j = run(tmp_path, monkeypatch, capsys, "--org", ORG, "--checkouts", str(checkouts),
                                        "--apply", "labels", "--apply", "comments", "--apply", "close-track")
    assert rc == 0
    sent = {(m, u) for m, u, _p in gh.sent}
    assert ("POST", f"/repos/{SHOP}/issues/10/labels") in sent and ("DELETE", f"/repos/{SHOP}/issues/10/labels/ssvc%3Aattend") in sent
    assert ("POST", f"/repos/{SHOP}/issues/10/comments") in sent                          # none yet: created
    assert ("PATCH", f"/repos/{SHOP}/issues/comments/901") in sent                         # found by its marker: edited in place
    assert ("POST", f"/repos/{SHOP}/issues/11/comments") not in sent
    assert [(m, u, p) for m, u, p in gh.sent if "/pulls/" in u] == [("PATCH", f"/repos/{SHOP}/pulls/10", {"state": "closed"})]
    body = next(p["body"] for m, u, p in gh.sent if u == f"/repos/{SHOP}/issues/10/comments")
    assert body.startswith(drain.MARKER) and "**SSVC: Track**" in body and "`lodash@4.17.20`" in body
    assert "index.js:2" in body and "claude" in body and "CVE-2021-23337" in body
    assert f"[alert 1](https://github.com/{SHOP}/security/dependabot/1)" in body and "#1" not in body   # `#1` would link issue 1
    assert "CVE-2020-28500, GHSA-29mw-wpgm-hmr9: `unreachable`" in body
    assert "ghp_" not in body and "[REDACTED:" in body                                    # credential redaction holds here too
    assert "```text\nread lodash for CVE-2020-28500; cc @maintainer\n```" in body          # judge text is inert: no mention fires


def test_track_on_exposure_alone_is_never_closed():
    row = {"package": "express", "decision": "Track", "reachability": "unavailable", "reach_source": ""}
    bump = drain.Bump(BILLING, 3, "", "dependabot/npm_and_yarn/express-4.19.2", "npm", "", ["express"])
    assert drain.closable([row], bump) == (False, "express is Track without an accepted not_reachable (reachability unavailable)")
    ok = {**row, "reachability": "unreachable", "reach_source": "claude"}
    assert drain.closable([ok], bump)[0]
    assert not drain.closable([ok, row], bump)[0]
    grouped = drain.Bump(BILLING, 3, "", "dependabot/npm_and_yarn/multi-1a2b3c", "npm", "", ["express", "qs"])
    assert drain.closable([ok], grouped) == (False, "the PR also bumps qs")
    assert not drain.closable([{**ok, "suspected_malicious": True}], bump)[0]


def test_an_unchanged_comment_is_not_rewritten(gh, checkouts, tmp_path, monkeypatch, capsys):
    run(tmp_path, monkeypatch, capsys, "--repo", SHOP, "--checkouts", str(checkouts), "--apply", "comments")
    for _m, u, p in gh.sent:
        gh.comments[int(u.split("/")[5])] = [{"id": 1, "body": p["body"]}]
    gh.sent.clear()
    run(tmp_path, monkeypatch, capsys, "--repo", SHOP, "--checkouts", str(checkouts), "--apply", "comments")
    assert not gh.sent


# --- inputs and outputs -------------------------------------------------------------

def test_alerts_that_are_not_visible_stop_with_a_clear_message(gh, tmp_path, monkeypatch, capsys):
    rc, _out, err, rows, _s, _j = run(tmp_path, monkeypatch, capsys, "--repo", f"{ORG}/hidden")
    assert rc == 2 and not rows and "Dependabot alerts: read" in err


def test_sweep_jsonl_is_the_shape_sweep_py_consumes(gh, checkouts, tmp_path, monkeypatch, capsys):
    run(tmp_path, monkeypatch, capsys, "--org", ORG, "--checkouts", str(checkouts))
    recs = [json.loads(ln) for ln in next((tmp_path / "runs").glob("drain-*/sweep.jsonl")).read_text().splitlines()]
    lo = next(r for r in recs if r["facts"]["package"] == "lodash")
    assert lo["kind"] == "keep" and lo["pr"] == f"{SHOP}#10"
    assert lo["facts"]["advisories"][1] == ["lodash"] and "CVE-2021-23337" in lo["facts"]["advisories"][0]
    c = candidate_from_record(lo, ExposureMap.load(FIX / "exposure.tsv"))
    assert (c.repo, c.pr_number, c.ecosystem, c.version, c.exposure_class) == (SHOP, 10, "npm", "4.17.20", "public-internet")


def test_report_carries_alerts_pull_request_funnel_misses_and_blind(gh, checkouts, tmp_path, monkeypatch, capsys):
    _rc, _out, _err, rows, summary, _j = run(tmp_path, monkeypatch, capsys, "--org", ORG, "--checkouts", str(checkouts))
    h = render(rows, summary)
    assert f'href="https://github.com/{SHOP}/security/dependabot/1"' in h and f'href="https://github.com/{SHOP}/pull/10"' in h
    assert "Per repo" in h and "Not in the exposure map" in h and "shop:tools/scripts" in h
    assert "Blind" in h and "requests has no pinned version" in h and "Per advisory" in h
    assert "src=" not in h and "ghp_" not in h
    evil = [{**rows[0], "alert_urls": ['javascript:alert(1)"><script>'], "pr_url": "http://elsewhere.example/x"}]
    assert "javascript:" not in render(evil, summary) and "elsewhere.example" not in render(evil, summary)


def test_alert_strings_are_validated_before_they_reach_a_path_or_a_url(gh, checkouts, tmp_path, monkeypatch, capsys):
    gh.alerts[0]["dependency"]["manifest_path"] = "../../etc/passwd"
    gh.alerts[1]["dependency"]["package"]["ecosystem"] = "actions"
    gh.alerts[4]["repository"]["full_name"] = f"{ORG}/.."
    _rc, _out, _err, rows, summary, judge = run(tmp_path, monkeypatch, capsys, "--org", ORG, "--checkouts", str(checkouts))
    why = {b["alerts"][0]: b["why"] for b in summary["drain"]["blind"]}
    assert "not usable" in why[1] and why[2] == "ecosystem actions has no reader"
    assert "minimist" not in by_pkg(rows)                                 # a repo name that is no repo name: dropped
    assert not any("etc" in p for p, _d, _c in judge.asked) and not any("passwd" in g for g in gh.gets)


def test_app_installation_tokens_are_accepted_and_a_malformed_one_is_reported(monkeypatch, capsys):
    """Installation tokens are now hundreds of characters with "." and "-": they must not read as "no token"."""
    from doublestrain import redact
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    app = "ghs_" + "Ab1-cd_2.Ef" * 34                                   # ~380 characters
    monkeypatch.setenv("SSVC_GITHUB_TOKEN", app)
    assert github.token() == app
    assert app[10:40] not in redact.redact(f"Authorization: Bearer {app} sent")
    monkeypatch.setattr(github, "_TOKEN_WARNED", False)
    monkeypatch.setenv("SSVC_GITHUB_TOKEN", '"ghp_' + "a" * 36 + '"')    # quoted in a .env file
    assert github.token() == "" and github.token() == ""
    err = capsys.readouterr().err
    assert err.count("GitHub token ignored: 42 characters") == 1 and "ghp_" not in err
    monkeypatch.setenv("SSVC_GITHUB_TOKEN", "x\r\nHost: evil" + "a" * 20)
    assert github.token() == ""

"""Spec carry-over: a spec moves to another version only when the vulnerable region is byte-identical."""
import json
from pathlib import Path

import pytest

from doublestrain import pkgsrc
from doublestrain.judges import spec_carry
from doublestrain.judges.base import ReachQuery


def _pkg(root: Path, name: str, version: str, files: dict, tag: str = "aaaaaaaaaaaa") -> Path:
    d = root / f"{name}@{version}-{tag}"
    for rel, text in files.items():
        (d / rel).parent.mkdir(parents=True, exist_ok=True)
        (d / rel).write_text(text)
    d.with_name(d.name + ".json").write_text("{}")
    return d


BASE = {"package.json": json.dumps({"name": "zipx", "version": "1.0.0", "main": "lib/index.js"}),
        "lib/index.js": "exports.extract = require('./extract').extract\n",
        "lib/extract.js": "function extract(path) {\n  // writes entries\n  return path\n}\nexports.extract = extract\n",
        "lib/util.js": "exports.noop = () => 1\n"}


@pytest.fixture
def env(tmp_path, monkeypatch):
    src = tmp_path / "pkgsrc"; cache = tmp_path / "triggers"
    monkeypatch.setattr(pkgsrc, "cache_root", lambda: src)
    monkeypatch.setattr(spec_carry, "_INDEX", {"mtime": None, "rows": []})
    donor = _pkg(src, "zipx", "1.0.0", BASE)
    spec = {"triggers": [{"package": "zipx@1.0.0", "entry": "zipx.extract(path)", "condition": "always",
                          "input": "archive", "verified": ["zipx@1.0.0/lib/extract.js:2"]}],
            "not_triggerable": False,
            "parents": [{"package": "app-lib", "reaches": False, "how": "never calls it", "verified": []}],
            "packages": ["app-lib@2.0.0", "zipx@1.0.0"], "parents_checked": True, "confidence": 0.9}
    cache.mkdir()
    (cache / "donorkey.json").write_text(json.dumps(spec))
    q0 = ReachQuery(repo_path=str(tmp_path), ecosystem="npm", dependency="zipx", version="1.0.0",
                    cve="CVE-1", advisory="zip slip", vuln_symbols=("extract",))
    spec_carry.index_spec(cache, "donorkey", "sid1", "sonnet", q0, [("zipx@1.0.0", donor), ("app-lib@2.0.0", tmp_path)])
    return tmp_path, src, cache


def _q(tmp, version="1.0.1"):
    return ReachQuery(repo_path=str(tmp), ecosystem="npm", dependency="zipx", version=version,
                      cve="CVE-1", advisory="zip slip", vuln_symbols=("extract",))


def test_identical_region_carries_with_versions_swapped_and_provenance(env):
    tmp, src, cache = env
    # 1.0.1 differs only outside the region (util.js, the version string)
    rec_dir = _pkg(src, "zipx", "1.0.1", {**BASE, "lib/util.js": "exports.noop = () => 2\n",
                                         "package.json": json.dumps({"name": "zipx", "version": "1.0.1", "main": "lib/index.js"})})
    spec, rec = spec_carry.carry(cache, _q(tmp), [("zipx@1.0.1", rec_dir), ("app-lib@2.0.0", tmp)], "sonnet", "sid1", "mine")
    assert rec["carried"] and rec["from"] == "1.0.0"
    assert spec["triggers"][0]["package"] == "zipx@1.0.1"
    assert spec["triggers"][0]["verified"] == ["zipx@1.0.1/lib/extract.js:2"]
    assert spec["parents"][0]["package"] == "app-lib" and "parents_checked" not in spec   # same parent version: kept
    assert spec["carried_from"]["version"] == "1.0.0"


def test_a_changed_cited_file_blocks_the_carry(env):
    tmp, src, cache = env
    rec_dir = _pkg(src, "zipx", "1.0.1", {**BASE, "lib/extract.js": BASE["lib/extract.js"].replace("writes", "checks then writes")})
    spec, rec = spec_carry.carry(cache, _q(tmp), [("zipx@1.0.1", rec_dir)], "sonnet", "sid1", "mine")
    assert spec is None and "region differs" in rec["why"]


def test_a_new_file_naming_the_symbol_blocks_the_carry(env):
    """An absence claim ("only extract() reaches it") can't carry if a new file calls extract."""
    tmp, src, cache = env
    rec_dir = _pkg(src, "zipx", "1.0.1", {**BASE, "lib/stream.js": "const { extract } = require('./extract')\n"})
    spec, rec = spec_carry.carry(cache, _q(tmp), [("zipx@1.0.1", rec_dir)], "sonnet", "sid1", "mine")
    assert spec is None and "lib/stream.js" in rec["why"]


def test_a_changed_entry_map_blocks_the_carry(env):
    tmp, src, cache = env
    rec_dir = _pkg(src, "zipx", "1.0.1", {**BASE, "package.json": json.dumps({"name": "zipx", "main": "lib/other.js"})})
    spec, rec = spec_carry.carry(cache, _q(tmp), [("zipx@1.0.1", rec_dir)], "sonnet", "sid1", "mine")
    assert spec is None and "#entry" in rec["why"]


def test_parents_at_another_version_are_dropped_not_kept(env):
    tmp, src, cache = env
    rec_dir = _pkg(src, "zipx", "1.0.1", BASE)
    spec, _ = spec_carry.carry(cache, _q(tmp), [("zipx@1.0.1", rec_dir), ("app-lib@3.0.0", tmp)], "sonnet", "sid1", "mine")
    assert spec is not None and spec["parents"] == [] and spec["carried_from"]["parents_dropped"] == 1


def test_a_trigger_in_another_package_needs_that_exact_version(env):
    tmp, src, cache = env
    p = cache / "donorkey.json"; s = json.loads(p.read_text())
    s["triggers"].append({"package": "wrapper@1.0.0", "entry": "wrapper.unpack()", "verified": []}); p.write_text(json.dumps(s))
    rec_dir = _pkg(src, "zipx", "1.0.1", BASE)
    spec, rec = spec_carry.carry(cache, _q(tmp), [("zipx@1.0.1", rec_dir), ("wrapper@1.1.0", tmp)], "sonnet", "sid1", "mine")
    assert spec is None and "wrapper@1.0.0" in rec["why"]


def test_other_keys_never_donate(env):
    tmp, src, cache = env
    rec_dir = _pkg(src, "zipx", "1.0.1", BASE)
    for q in (ReachQuery(repo_path=str(tmp), ecosystem="npm", dependency="zipx", version="1.0.1", cve="CVE-2",
                         advisory="zip slip", vuln_symbols=("extract",)),           # another advisory
              ReachQuery(repo_path=str(tmp), ecosystem="npm", dependency="zipx", version="1.0.1", cve="CVE-1",
                         advisory="edited advisory text", vuln_symbols=("extract",))):
        assert spec_carry.carry(cache, q, [("zipx@1.0.1", rec_dir)], "sonnet", "sid1", "mine")[0] is None
    assert spec_carry.carry(cache, _q(tmp), [("zipx@1.0.1", rec_dir)], "opus", "sid1", "mine")[0] is None   # another model
    go = ReachQuery(repo_path=str(tmp), ecosystem="maven", dependency="zipx", version="1.0.1", cve="CVE-1",
                    advisory="zip slip", vuln_symbols=("extract",))
    assert "not covered" in spec_carry.carry(cache, go, [("zipx@1.0.1", rec_dir)], "sonnet", "sid1", "mine")[1]["why"]


def test_build_spec_carries_on_a_miss_and_eval_mode_never_touches_the_own_spec(env, monkeypatch):
    from doublestrain.judges import split
    tmp, src, cache = env
    monkeypatch.setattr(split, "_spec_cache", lambda: cache)
    monkeypatch.setattr(split, "spec_system", lambda eco: ("system", "sid1"))
    monkeypatch.setattr(split, "_bin", lambda: None)            # no model: parents completion can't run
    rec_dir = _pkg(src, "zipx", "1.0.1", BASE)
    sources = [("zipx@1.0.1", rec_dir), ("app-lib@2.0.0", tmp)]
    q = _q(tmp)
    key = split._spec_key(q, sources, "sonnet")
    # measurement mode: the row's own spec exists, the carried one is used instead and kept apart
    (cache / f"{key}.json").write_text(json.dumps({"triggers": [], "not_triggerable": True, "parents": [], "own": True}))
    ev = tmp / "eval"
    monkeypatch.setenv("SSVC_SPEC_CARRY_EVAL", str(ev))
    spec, _ = split.build_spec(q, sources, "sonnet", 30)
    assert spec["carried_from"]["version"] == "1.0.0" and (ev / f"{key}.json").is_file()
    assert json.loads((cache / f"{key}.json").read_text())["own"] is True
    assert json.loads((ev / "decisions.jsonl").read_text().splitlines()[0])["carried"] is True
    # normal mode on a miss: carried into the cache, indexed for the next version
    monkeypatch.delenv("SSVC_SPEC_CARRY_EVAL"); monkeypatch.setenv("SSVC_SPEC_CARRY", "1")
    (cache / f"{key}.json").unlink()
    spec, _ = split.build_spec(q, sources, "sonnet", 30)
    assert spec["carried_from"]["version"] == "1.0.0" and (cache / f"{key}.json").is_file()
    assert any(r["key"] == key and r["ver"] == "1.0.1" for r in spec_carry._rows(cache))
    # off by default: no carry
    monkeypatch.delenv("SSVC_SPEC_CARRY"); (cache / f"{key}.json").unlink()
    monkeypatch.setattr(split, "_new_spec", lambda *a, **k: (None, None))
    assert split.build_spec(q, sources, "sonnet", 30)[0] is None

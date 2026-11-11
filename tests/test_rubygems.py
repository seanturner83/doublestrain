"""RubyGems projects: Gemfile.lock + Gemfile -> deps, dev split (Gemfile groups), chains,
Ruby require/constant import sites, the not_reachable hold, and verified source from a
built .gem (registry-checksum fallback) and from a pinned git commit. Offline: the .gem
test builds the archive itself and patches the network fetch."""
import gzip
import hashlib
import io
import json
import tarfile

import pytest

from doublestrain import names, osv, pkgsrc, rubygems
from doublestrain.judges import depgraph
from doublestrain.judges.base import Verdict
from doublestrain.judges.usage import guard_not_reachable, usage_summary

LOCK = """\
GIT
  remote: https://github.com/acme/widget.git
  revision: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  specs:
    widget (0.3.0)
      activesupport

PATH
  remote: engines/myengine
  specs:
    myengine (0.1.0)
      rails

GEM
  remote: https://rubygems.org/
  specs:
    actionpack (7.1.3)
      actionview (= 7.1.3)
      rack (~> 2.0)
    actionview (7.1.3)
    activesupport (7.1.3)
      concurrent-ruby (~> 1.0)
    concurrent-ruby (1.2.3)
    nokogiri (1.16.2-x86_64-linux)
    rack (2.2.8)
    rails (7.1.3)
      actionpack (= 7.1.3)
    rspec (3.13.0)

PLATFORMS
  ruby
  x86_64-linux

DEPENDENCIES
  nokogiri
  rails
  rspec
  widget!
  myengine!

CHECKSUMS
  rack (2.2.8) sha256=1111111111111111111111111111111111111111111111111111111111111111

BUNDLED WITH
   2.5.3
"""

GEMFILE = """\
source 'https://rubygems.org'
gem 'rails', '~> 7.1'
gem 'nokogiri'
gem 'widget', git: 'https://github.com/acme/widget.git'
gem 'myengine', path: 'engines/myengine'

group :development, :test do
  gem 'rspec'
end
"""


@pytest.fixture
def app(tmp_path):
    (tmp_path / "Gemfile.lock").write_text(LOCK)
    (tmp_path / "Gemfile").write_text(GEMFILE)
    (tmp_path / "app" / "models").mkdir(parents=True)
    (tmp_path / "app/models/user.rb").write_text(
        "require 'active_support/all'\n"
        "# ActiveSupport in a comment is not a use\n"
        "class User\n  include ActiveSupport::Concern\n  Nokogiri::HTML('<a>')\nend\n")
    (tmp_path / "app/dyn.rb").write_text("klass = params[:c].constantize\n")
    (tmp_path / "spec").mkdir()
    (tmp_path / "spec/user_spec.rb").write_text("require 'active_support'\nActiveSupport::Deprecation\n")
    return tmp_path


def test_lock_dev_split_versions_and_platform(app):
    lock = rubygems.load(app)
    assert "nokogiri@1.16.2" in lock.pkgs                            # platform suffix stripped
    assert lock.pkgs["nokogiri@1.16.2"].platform == "x86_64-linux"
    assert lock.pkgs["myengine@0.1.0"].local                        # PATH gem: the app's own code
    assert lock.pkgs["widget@0.3.0"].git_url and lock.pkgs["widget@0.3.0"].git_ref == "a" * 40
    assert lock.pkgs["rack@2.2.8"].sha256 == "1" * 64               # CHECKSUMS section
    # rspec is the only development/test gem; everything a prod root reaches is production
    runtime = lock.runtime()
    assert "rspec@3.13.0" not in runtime
    assert {"activesupport@7.1.3", "actionview@7.1.3", "rack@2.2.8", "concurrent-ruby@1.2.3"} <= runtime
    assert "rspec@3.13.0" in lock.dev_roots and "rspec@3.13.0" not in lock.prod_roots


def test_parse_rubygems_deps(app):
    deps = {d.name: d for d in osv.parse_rubygems(app)}
    assert "myengine" not in deps                                   # PATH package: the app's own code
    assert deps["rails"].direct and deps["rails"].ecosystem == "RubyGems"
    assert deps["rspec"].dev and not deps["actionview"].direct
    assert not deps["activesupport"].dev                            # reached from a prod root (widget)
    found, used = osv.find_deps(app)
    assert "Gemfile.lock" in used and any(d.name == "nokogiri" and d.version == "1.16.2" for d in found)
    assert osv._eco("RubyGems") == "rubygems"
    assert names.same("nokogiri", "nokogiri", "rubygems") and not names.same("Nokogiri", "nokogiri", "rubygems")


def test_chains_follow_dependency_edges(app):
    g = depgraph.load(app, "rubygems")
    assert ["rails@7.1.3", "actionpack@7.1.3", "actionview@7.1.3"] in depgraph.chains(g, "actionview", "7.1.3")
    assert "concurrent-ruby@1.2.3" in g.edges["activesupport@7.1.3"]
    assert g.nodes["widget@0.3.0"]["integrity"] == f"git+https://github.com/acme/widget.git#{'a' * 40}"
    assert g.nodes["rack@2.2.8"]["integrity"] == "sha256:" + "1" * 64
    assert g.nodes["activesupport@7.1.3"]["integrity"] == ""        # no CHECKSUMS line: registry fallback


def test_ruby_import_sites_by_require_and_constant(app):
    u = usage_summary(str(app), "rubygems", "activesupport", version="7.1.3")
    sites = u.import_sites
    assert any(s.startswith("app/models/user.rb:1:") for s in sites)   # require 'active_support/all'
    assert any(s.startswith("app/models/user.rb:4:") for s in sites)   # ActiveSupport::Concern
    assert not any(s.startswith("app/models/user.rb:2:") for s in sites)   # the comment line
    assert any(s.startswith("spec/user_spec.rb") and s.endswith("(test code)") for s in sites)
    u = usage_summary(str(app), "rubygems", "nokogiri", version="1.16.2")
    assert any(s.startswith("app/models/user.rb:5:") for s in u.import_sites)   # Nokogiri::HTML
    u = usage_summary(str(app), "rubygems", "rails", version="7.1.3")
    assert any(s.startswith("app/dyn.rb:1:") for s in u.dynamic_sites) and not u.closed_world  # constantize


def test_rubygems_not_reachable_is_held_except_for_split(app, monkeypatch):
    # rb4 lifted the hold for split, which still settles only with claude agreeing (corroborate_ecosystems)
    monkeypatch.delenv("SSVC_NR_UNMEASURED", raising=False)
    u = usage_summary(str(app), "rubygems", "rack", version="2.2.8")
    v, note = guard_not_reachable(Verdict.NOT_REACHABLE, u, "workstation")
    assert v == Verdict.UNSURE and "no measured floor for rubygems" in note
    assert guard_not_reachable(Verdict.NOT_REACHABLE, u, "split")[0] == Verdict.NOT_REACHABLE


def _build_gem(files: dict[str, str]) -> bytes:
    """A .gem: an outer tar whose data.tar.gz holds `files` (paths kept, e.g. lib/foo.rb)."""
    inner = io.BytesIO()
    with tarfile.open(fileobj=inner, mode="w") as t:
        for path, content in files.items():
            b = content.encode()
            ti = tarfile.TarInfo(path)
            ti.size = len(b)
            t.addfile(ti, io.BytesIO(b))
    data_gz = gzip.compress(inner.getvalue())
    outer = io.BytesIO()
    with tarfile.open(fileobj=outer, mode="w") as t:
        for name, body in (("metadata.gz", gzip.compress(b"--- !ruby/object:Gem::Specification\n")),
                           ("data.tar.gz", data_gz)):
            ti = tarfile.TarInfo(name)
            ti.size = len(body)
            t.addfile(ti, io.BytesIO(body))
    return outer.getvalue()


def test_extract_gem_keeps_ruby_source_with_its_tree(tmp_path):
    gem = _build_gem({"lib/foo.rb": "module Foo; end\n", "lib/foo/bar.rb": "class Bar; end\n",
                      "README.md": "not ruby\n", "ext/foo/extconf.rb": "require 'mkmf'\n"})
    stats = pkgsrc._extract_gem(gem, tmp_path / "out", pkgsrc.RUBYGEMS_KEEP)
    got = sorted(p.relative_to(tmp_path / "out").as_posix() for p in (tmp_path / "out").rglob("*") if p.is_file())
    assert got == ["ext/foo/extconf.rb", "lib/foo.rb", "lib/foo/bar.rb"]   # lib/ kept, README dropped
    assert stats["written"] == 3 and stats["skipped_ext"] == 1


def test_fetch_rubygems_verifies_against_registry_checksum(tmp_path, monkeypatch):
    monkeypatch.setenv("SSVC_PKGSRC_CACHE", str(tmp_path))
    gem = _build_gem({"lib/thing.rb": "class Thing; end\n"})
    want = hashlib.sha256(gem).hexdigest()
    monkeypatch.setattr(pkgsrc, "_get", lambda url, cap, timeout=60.0: gem)
    monkeypatch.setattr(pkgsrc, "rubygems_checksum", lambda name, version: want)
    d = pkgsrc.fetch_rubygems("thing", "1.0.0", "")                 # no lock sha: registry fallback
    assert (d / "lib/thing.rb").read_text() == "class Thing; end\n"
    manifest = json.loads(d.with_name(d.name + ".json").read_text())
    assert manifest["verified"]["registry_only"] and manifest["ecosystem"] == "rubygems"


def test_fetch_rubygems_rejects_mismatched_and_unverifiable(tmp_path, monkeypatch):
    monkeypatch.setenv("SSVC_PKGSRC_CACHE", str(tmp_path))
    gem = _build_gem({"lib/thing.rb": "x\n"})
    monkeypatch.setattr(pkgsrc, "_get", lambda url, cap, timeout=60.0: gem)
    # a lock sha256 that doesn't match the bytes
    with pytest.raises(pkgsrc.Rejected, match="does not match the lockfile sha256"):
        pkgsrc.fetch_rubygems("thing", "1.0.0", "sha256:" + "0" * 64)
    # no lock sha and the registry integrity turned off
    monkeypatch.setenv("SSVC_RUBYGEMS_REGISTRY_INTEGRITY", "0")
    with pytest.raises(pkgsrc.Rejected, match="registry integrity is off"):
        pkgsrc.fetch_rubygems("thing", "1.0.0", "")
    # no checksum on the compact index
    monkeypatch.delenv("SSVC_RUBYGEMS_REGISTRY_INTEGRITY", raising=False)
    monkeypatch.setattr(pkgsrc, "rubygems_checksum", lambda name, version: "")
    with pytest.raises(pkgsrc.Rejected, match="no checksum on the compact index"):
        pkgsrc.fetch_rubygems("thing", "1.0.0", "")


_OEMBED_LOCK = """\
GEM
  remote: https://rubygems.org/
  specs:
    ruby-oembed (0.16.1)
    rexml (3.2.6)
    rubocop (1.57.1)

PLATFORMS
  ruby

DEPENDENCIES
  ruby-oembed
  rexml
  rubocop

CHECKSUMS
  ruby-oembed (0.16.1) sha256=2222222222222222222222222222222222222222222222222222222222222222

BUNDLED WITH
   2.5.3
"""

_OEMBED_GEMFILE = """\
source 'https://rubygems.org'
gem 'ruby-oembed'
gem 'rexml'

group :development, :test do
  gem 'rubocop'
end
"""


def _oembed_app(tmp_path, monkeypatch):
    (tmp_path / "Gemfile.lock").write_text(_OEMBED_LOCK)
    (tmp_path / "Gemfile").write_text(_OEMBED_GEMFILE)
    (tmp_path / "app/services").mkdir(parents=True)
    (tmp_path / "app/services/fetch_link_card_service.rb").write_text(
        'require "oembed"\n\ndef attempt_oembed(url)\n  response = OEmbed::Providers.get(url)\nend\n')
    (tmp_path / "spec").mkdir()
    (tmp_path / "spec/oembed_spec.rb").write_text("OEmbed::Providers.get('http://x')\n")
    # a verified cached copy of ruby-oembed whose XML backend parses via REXML::Document
    cache = tmp_path / "pkgsrc"
    src = cache / "rubygems+ruby-oembed@0.16.1-abcdef012345"
    (src / "lib/oembed/formatter/xml/backends").mkdir(parents=True)
    (src / "lib/oembed/formatter/xml/backends/rexml.rb").write_text(
        'require "rexml/document"\nmodule OEmbed\n  def decode(xml)\n    doc = ::REXML::Document.new(xml)\n  end\nend\n')
    (src / "lib/oembed.rb").write_text("module OEmbed\nend\n")
    src.with_name(src.name + ".json").write_text("{}")
    monkeypatch.setenv("SSVC_PKGSRC_CACHE", str(cache))
    monkeypatch.delenv("SSVC_PKGSRC", raising=False)   # cache-only path, no network
    return tmp_path


_TREE_ADV = "REXML DoS parsing an XML with many deep elements via the tree parser API like REXML::Document.new"


def test_rexml_bridge_note_names_production_gem_and_app_call_site(tmp_path, monkeypatch):
    from doublestrain.judges.rubyclients import rexml_bridge_note, _bridges
    _bridges.cache_clear()
    app = _oembed_app(tmp_path, monkeypatch)
    note = rexml_bridge_note(str(app), "rubygems", "rexml", _TREE_ADV, "3.2.6")
    assert "ruby-oembed 0.16.1 parses XML via REXML::Document" in note
    assert "rexml.rb:4" in note                                  # the REXML::Document.new line
    assert "app/services/fetch_link_card_service.rb:4" in note   # OEmbed::Providers.get site
    assert "spec/oembed_spec.rb" not in note                      # test sites excluded
    assert "rubocop" not in note                                  # dev-group gem not a bridge
    # fed to every tier and present in the usage text
    u = usage_summary(str(app), "rubygems", "rexml", version="3.2.6", advisory=_TREE_ADV)
    assert u.framework == note and note.splitlines()[0] in u.text


def test_rexml_bridge_note_scope_and_other_rows(tmp_path, monkeypatch):
    from doublestrain.judges.rubyclients import rexml_bridge_note, _bridges
    _bridges.cache_clear()
    app = _oembed_app(tmp_path, monkeypatch)
    # SAX2/pull-only and Ruby-3.1-only advisories are not widened by a tree-parser bridge
    sax = "REXML DoS parsing an XML with many entity expansions with SAX2 or pull parser API"
    ruby = "REXML ReDoS; this does not happen with Ruby 3.2 or later. Ruby 3.1 is the only affected maintained Ruby"
    assert rexml_bridge_note(str(app), "rubygems", "rexml", sax, "3.2.6") == ""
    assert rexml_bridge_note(str(app), "rubygems", "rexml", ruby, "3.2.6") == ""
    # not a rexml row, and not rubygems: no note
    assert rexml_bridge_note(str(app), "rubygems", "nokogiri", _TREE_ADV, "1.16.2") == ""
    assert rexml_bridge_note(str(app), "composer", "rexml", _TREE_ADV, "3.2.6") == ""


def test_rexml_bridge_note_actionpack_xml_parser_request_body(tmp_path, monkeypatch):
    """actionpack-xml_parser registers a request-body XML parser (Hash.from_xml -> XmlMini REXML),
    so the note fires with no app call site; a non-REXML XmlMini backend override silences it."""
    from doublestrain.judges.rubyclients import rexml_bridge_note, _bridges
    lock = """\
GEM
  remote: https://rubygems.org/
  specs:
    actionpack-xml_parser (2.0.1)
    rexml (3.2.6)

PLATFORMS
  ruby

DEPENDENCIES
  actionpack-xml_parser
  rexml

CHECKSUMS
  actionpack-xml_parser (2.0.1) sha256=3333333333333333333333333333333333333333333333333333333333333333

BUNDLED WITH
   2.5.3
"""
    (tmp_path / "Gemfile.lock").write_text(lock)
    (tmp_path / "Gemfile").write_text("source 'https://rubygems.org'\ngem 'actionpack-xml_parser'\ngem 'rexml'\n")
    (tmp_path / "config").mkdir()
    (tmp_path / "config/application.rb").write_text("require 'action_pack/xml_parser'\n")
    cache = tmp_path / "pkgsrc"
    src = cache / "rubygems+actionpack-xml_parser@2.0.1-abcdef012345"
    (src / "lib/action_pack").mkdir(parents=True)
    (src / "lib/action_pack/xml_parser.rb").write_text(
        "module ActionPack\n  class XmlParser\n    def call(env)\n      Hash.from_xml(raw_post) || {}\n    end\n  end\nend\n")
    src.with_name(src.name + ".json").write_text("{}")
    monkeypatch.setenv("SSVC_PKGSRC_CACHE", str(cache))
    monkeypatch.delenv("SSVC_PKGSRC", raising=False)
    adv = "REXML DoS parsing an XML with many deep elements (tree parser API like REXML::Document.new)"
    _bridges.cache_clear()
    note = rexml_bridge_note(str(tmp_path), "rubygems", "rexml", adv, "3.2.6")
    assert "actionpack-xml_parser 2.0.1 registers an application/xml request-body params parser" in note
    assert "xml_parser.rb:4" in note and "no explicit app call site" in note
    # an app that points XmlMini at a non-REXML backend silences it
    (tmp_path / "config/initializers").mkdir()
    (tmp_path / "config/initializers/xml.rb").write_text('ActiveSupport::XmlMini.backend = "Nokogiri"\n')
    _bridges.cache_clear()
    assert rexml_bridge_note(str(tmp_path), "rubygems", "rexml", adv, "3.2.6") == ""

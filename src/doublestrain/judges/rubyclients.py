"""Production gems that parse untrusted XML through REXML's tree parser (rubyclients).

rb3's held-out pair misses were all one app's rexml tree-parser DoS rows reached through
ruby-oembed, a PRODUCTION gem that parses attacker-controlled oembed XML via
`REXML::Document.new`. Both split and opus called REXML "test-only" because the app's own
code never names REXML — they missed that a production dependency bridges to it.

`rexml_bridge_note` states that fact for the judge: which XML-parsing production gems the app
actually calls, confirmed to parse via `REXML::Document` in their own installed source (the
copy pkgsrc verified against Gemfile.lock), with the app's call sites. It is added to the
usage every tier sees and salted into the judge cache key, so only rexml rows are re-asked.

Like phpclients.py (which knows Laravel's `Http::` API), this uses a curated table of gems
whose job is parsing XML, each with the specific entry its callers use. It deliberately does
NOT flag gems that merely vendor REXML or only WRITE XML (rubocop's JUnit formatter,
brakeman), and it fires only when the app has a real, non-test call site. Scope: silent on the
SAX2/pull-only CVE and the Ruby-3.1-only ReDoS, which a tree-parser bridge does not widen.
"""
import functools
import re
from pathlib import Path

from .. import pkgsrc
from ..rubygems import normalize

# Curated XML-parsing bridges: gem -> (app call-site regex, a source file expected to hold the
# REXML::Document use). The note fires for a gem only when it is a PRODUCTION dependency, its
# installed source really parses via REXML::Document, and the app calls the entry below.
_BRIDGES = {
    "ruby-oembed": (re.compile(r"\bOEmbed::(?:Providers|ProviderDiscovery)\b|OEmbed::Providers\.(?:get|find)"),
                    "lib/oembed/formatter/xml/backends/rexml.rb"),
    "multi_xml":   (re.compile(r"\bMultiXml\.parse\b"), "lib/multi_xml/parsers/rexml.rb"),
    "crack":       (re.compile(r"\bCrack::XML\b"), "lib/crack/xml.rb"),
    "xml-simple":  (re.compile(r"\bXmlSimple\b|\.xml_in\b"), "lib/xmlsimple.rb"),
    "plist":       (re.compile(r"\bPlist\.(?:parse_xml|parse)\b"), "lib/plist/parser.rb"),
    # activesupport: Hash.from_xml routes to XmlMini, whose REXML backend uses REXML::Document. Only
    # Hash.from_xml is matched: a bare `from_xml` is any custom class method (OSM's Node.from_xml uses
    # libxml-ruby, not ActiveSupport). actionpack-xml_parser's request-body Hash.from_xml is handled below.
    "activesupport": (re.compile(r"\bHash\.from_xml\b"), "lib/active_support/xml_mini/rexml.rb"),
}
_TREE = re.compile(r"REXML::Document\.new|\bREXML::Document\b")
_MAX_FILE = 512 * 1024


def _scoped_out(advisory: str) -> bool:
    """True when the advisory's vulnerable code is NOT the tree parser, so a tree-parser
    bridge says nothing: the SAX2/pull-only DoS, or a ReDoS gated to a Ruby the app may not run."""
    a = advisory.lower()
    if ("sax2" in a or "pull parser" in a) and "tree parser" not in a and "document" not in a:
        return True
    if "does not happen with ruby 3.2" in a or "ruby 3.1 is the only affected" in a:
        return True
    return False


def _gem_src(name: str, version: str, integrity: str) -> Path | None:
    if pkgsrc.enabled():
        try:
            d = pkgsrc.fetch_rubygems(name, version, integrity)
            if d and Path(d).is_dir():
                return Path(d)
        except Exception:
            pass
    # cache-only: a verified copy from an earlier fetch (sibling .json manifest)
    for d in sorted(pkgsrc.cache_root().glob(f"rubygems+{name}@{version}-*")):
        if d.is_dir() and d.with_name(d.name + ".json").is_file():
            return d
    return None


def _tree_site(src: Path, expect_rel: str) -> str | None:
    """`name@ver/relpath:line` of the gem's own REXML::Document use. Prefers the curated file;
    the gem must really parse via the tree parser or no note is made (keeps the evidence honest)."""
    base = src.name
    cand = [src / expect_rel] if (src / expect_rel).is_file() else []
    cand += [p for p in src.rglob("*.rb") if p not in cand]
    for f in cand:
        rel = f.relative_to(src).as_posix()
        # a gem's own vendored copy of rexml is not that gem parsing: skip nested gem bundles
        if "/gems/rexml" in f"/{rel}" or re.search(r"/(?:vendor|bundle)/", f"/{rel}"):
            continue
        try:
            if f.stat().st_size > _MAX_FILE:
                continue
            for i, ln in enumerate(f.read_text(errors="replace").splitlines(), 1):
                if _TREE.search(ln):
                    return f"{base}/{rel}:{i}"
        except OSError:
            continue
    return None


@functools.lru_cache(maxsize=16)
def _bridges(repo_path: str) -> tuple:
    """Curated XML-parsing production gems present in the bundle whose installed source parses
    via REXML::Document: (gem, version, site, entry_regex). Cached per repo."""
    from . import depgraph
    root = Path(repo_path).expanduser().resolve()
    try:
        g = depgraph.load(root, "rubygems")
    except Exception:
        return ()
    byname = {}
    for n in g.nodes.values():
        if not n.get("dev"):
            byname.setdefault(normalize(n.get("name", "")), n)
    out = []
    for gem, (entry, expect_rel) in _BRIDGES.items():
        n = byname.get(normalize(gem))
        if not n:
            continue
        src = _gem_src(n["name"], n.get("version", ""), n.get("integrity", "") or "")
        if not src:
            continue
        site = _tree_site(src, expect_rel)
        if site:
            out.append((n["name"], n.get("version", ""), site, entry))
    if ap := _actionpack_xml(root, byname):
        out.append(ap)
    return tuple(out)


_FROM_XML = re.compile(r"\bHash\.from_xml\b")
_XMLMINI_OVERRIDE = re.compile(r"XmlMini\.backend\s*=\s*['\"](?:Nokogiri|LibXML)")


def _from_xml_site(src: Path) -> str | None:
    base = src.name
    for f in sorted(src.rglob("*.rb")):
        try:
            if f.stat().st_size > _MAX_FILE:
                continue
            for i, ln in enumerate(f.read_text(errors="replace").splitlines(), 1):
                if _FROM_XML.search(ln):
                    return f"{base}/{f.relative_to(src).as_posix()}:{i}"
        except OSError:
            continue
    return None


def _actionpack_xml(root: Path, byname: dict) -> tuple | None:
    """actionpack-xml_parser registers an application/xml request-body parser (Hash.from_xml ->
    ActiveSupport::XmlMini, whose default backend is REXML), so untrusted request XML reaches the
    REXML tree parser with no app call site. Returns a bridge entry (entry=None) unless the gem is
    absent/dev or the app points XmlMini at a non-REXML backend."""
    n = byname.get(normalize("actionpack-xml_parser"))
    if not n:
        return None
    from .usage import _app_files, is_test_path, _MAX_FILE_BYTES
    for f, rel in _app_files(root, (".rb", ".rake", ".ru")):
        if is_test_path(rel):
            continue
        try:
            if f.stat().st_size <= _MAX_FILE_BYTES and _XMLMINI_OVERRIDE.search(f.read_text(errors="replace")):
                return None                      # routed to a non-REXML XmlMini backend
        except OSError:
            continue
    src = _gem_src(n["name"], n.get("version", ""), n.get("integrity", "") or "")
    site = _from_xml_site(src) if src else None
    return (n["name"], n.get("version", ""), site, None) if site else None


def _app_sites(root: Path, entry: re.Pattern, limit: int = 5) -> list[str]:
    from .usage import _app_files, is_test_path, _MAX_FILE_BYTES
    out = []
    for f, rel in _app_files(root, (".rb", ".rake", ".ru")):
        if is_test_path(rel):
            continue
        try:
            if f.stat().st_size > _MAX_FILE_BYTES:
                continue
            for i, ln in enumerate(f.read_text(errors="replace").splitlines(), 1):
                s = ln.strip()
                if s.startswith("#"):
                    continue
                if entry.search(ln):
                    out.append(f"{rel.as_posix()}:{i} {s[:100]}")
                    if len(out) >= limit:
                        return out
        except OSError:
            continue
    return out


def rexml_bridge_note(repo_path: str, ecosystem: str, dependency: str, advisory: str = "", version: str = "") -> str:
    """A fact for rexml rows: XML-parsing production gems the app calls that parse via REXML's
    tree parser, with the app's call sites. Empty unless the advisory targets the tree parser,
    such a gem is a production dependency, and the app actually calls it."""
    if ecosystem != "rubygems" or normalize(dependency) != "rexml":
        return ""
    if advisory and _scoped_out(advisory):
        return ""
    root = Path(repo_path).expanduser().resolve()
    hits = []
    for name, ver, site, entry in _bridges(str(root)):
        if entry is None:                       # registers a request-body parser; no app call site needed
            hits.append((name, ver, site, None))
        elif app := _app_sites(root, entry):
            hits.append((name, ver, site, app))
    if not hits:
        return ""
    lines = ["[doublestrain note, checked in the installed gems' source: XML-parsing production gems here parse via "
             "REXML::Document (the tree parser this DoS targets). So REXML is NOT merely a test-only dependency; "
             "judge reachability by whether the XML reaching each is attacker-controlled (e.g. a fetched/user-supplied "
             "document, or any application/xml request body) or trusted (a configured backend):]"]
    for name, ver, site, app in hits:
        if app is None:
            lines.append(f"  - {name} {ver} registers an application/xml request-body params parser "
                         f"(Hash.from_xml -> ActiveSupport::XmlMini, default backend REXML; {site}); every XML request "
                         f"body is parsed by REXML's tree parser, with no explicit app call site.")
        else:
            lines.append(f"  - {name} {ver} parses XML via REXML::Document ({site}); app call sites:")
            lines += [f"      {s}" for s in app]
    return "\n".join(lines)

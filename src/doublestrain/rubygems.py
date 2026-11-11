"""Ruby Bundler projects: `Gemfile.lock` + the `Gemfile` beside it, read as data.

Nothing is installed or run (no `bundle`/`gem`: they run the gems' extconf and native
builds, and the code is untrusted). What the files give us:

- `Gemfile.lock`: every resolved gem, in `GEM` blocks (published gems, with a `remote:`
  registry), `GIT` blocks (a gem pinned to a repository `revision:`) and `PATH` blocks
  (a gem that is a local directory: the app's own code). Each spec is `name (version)`
  with its runtime dependency names indented beneath it (the graph's edges). Bundler
  resolves ONE version per gem for the whole app, so a dependency name resolves by name.
  `DEPENDENCIES` lists the app's direct gems (a `!` suffix means pinned to a GIT/PATH
  source). A `CHECKSUMS` section (Bundler >= 2.5) carries each gem's `sha256=` — the
  SHA-256 of its `.gem`, which `pkgsrc` verifies against.
- `Gemfile`: the app's own `gem` declarations and their groups. Gemfile.lock does NOT
  record groups, so which gems are development/test only (excluded by a production
  `bundle install --without development test`) is read from the Gemfile's `group` blocks
  and `group:` options, then propagated through the graph (a gem reached only from a
  dev-group root is dev). Without a readable Gemfile every gem counts as production.

A `.gemspec` version like `0.1.0` with a `PATH remote:` is the app's own component, not a
published version: it is kept in the graph but never queried. A gem line may carry a
platform (`nokogiri (1.16.0-x86_64-linux)`); the version is the part before the platform.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

# development/test-ish group names: these are excluded by a production bundle install.
_DEV = re.compile(r"^(dev|development|test|tests|testing|cucumber|lint|linting|rubocop|"
                  r"docs?|doc|benchmark|benchmarks|tools?|ci)$", re.I)
# a spec line: `    name (version[-platform])`, four spaces in; deps are indented further.
_SPEC = re.compile(r"^    ([A-Za-z0-9._-]+) \(([^()]+)\)$")
_DEP = re.compile(r"^      ([A-Za-z0-9._-]+)(?: \(.*\))?$")
_CHECKSUM = re.compile(r"^  ([A-Za-z0-9._-]+) \(([^()]+)\) sha256=([0-9a-f]{64})", re.I)
# a Gemfile `gem` declaration; the name is a single- or double-quoted string.
_GEM_DECL = re.compile(r"""^\s*gem\s+['"]([A-Za-z0-9._-]+)['"]""")
_GROUP_OPT = re.compile(r"""\bgroups?\s*:\s*(\[[^\]]*\]|:[A-Za-z0-9_]+)""")
_GROUP_BLOCK = re.compile(r"""^\s*group\s+(.+?)\s+do\b""")
_SYM = re.compile(r":([A-Za-z0-9_]+)")


def normalize(name: str) -> str:
    """Gem names are case-sensitive; only surrounding space is stripped."""
    return name.strip()


def version_of(raw: str) -> str:
    """The version OSV (and rubygems.org) know: the part of a lock spec before any
    platform suffix (`1.16.0-x86_64-linux` -> `1.16.0`, `1.4.2-java` -> `1.4.2`)."""
    return raw.split("-", 1)[0].strip()


def platform_of(raw: str) -> str:
    return raw.strip().partition("-")[2]


@dataclass(frozen=True)
class Pkg:
    name: str
    version: str
    requires: tuple[str, ...] = ()        # runtime dependency gem names
    platform: str = ""                    # "" = the pure-Ruby gem
    git_url: str = ""
    git_ref: str = ""                     # a GIT block's revision
    sha256: str = ""                      # from the lock's CHECKSUMS section, when present
    local: bool = False                   # a PATH gem: the app's own code

    @property
    def id(self) -> str:
        return f"{self.name}@{self.version}"


@dataclass
class Lock:
    root: Path
    pkgs: dict[str, Pkg]                               # id -> package
    edges: dict[str, tuple[str, ...]] = field(default_factory=dict)
    prod_roots: set[str] = field(default_factory=set)
    dev_roots: set[str] = field(default_factory=set)

    def reach(self, roots) -> set[str]:
        seen, todo = set(roots), list(roots)
        while todo:
            for c in self.edges.get(todo.pop(), ()):
                if c not in seen:
                    seen.add(c)
                    todo.append(c)
        return seen

    def runtime(self) -> set[str]:
        """Ids a production root reaches. Without any roots, every gem."""
        if not self.prod_roots and not self.dev_roots:
            return set(self.pkgs)
        return self.reach(self.prod_roots)

    def ids_of(self, name: str) -> list[str]:
        n = normalize(name)
        return [i for i, p in self.pkgs.items() if p.name == n]


def _gemfile_groups(repo: Path) -> tuple[set[str], set[str]] | None:
    """(production direct gem names, development/test-only direct gem names) from the
    Gemfile's `gem` declarations: a gem whose every group is dev/test is development,
    otherwise production. None when there is no readable Gemfile."""
    try:
        text = (repo / "Gemfile").read_text(errors="replace")
    except OSError:
        return None
    prod, dev, stack = set(), set(), []
    for raw in text.splitlines():
        stripped = raw.split("#", 1)[0]
        if (m := _GROUP_BLOCK.match(stripped)):
            stack.append({s for s in _SYM.findall(m.group(1))})
            continue
        if re.match(r"^\s*end\b", stripped) and stack:
            stack.pop()
            continue
        if (m := _GEM_DECL.match(stripped)):
            groups = set().union(*stack) if stack else set()
            if (g := _GROUP_OPT.search(stripped)):
                groups |= set(_SYM.findall(g.group(1)))
            (dev if groups and all(_DEV.match(x) for x in groups) else prod).add(m.group(1))
    return prod, dev - prod


def _parse_lock(text: str) -> tuple[dict[str, Pkg], dict[str, set[str]], set[str], dict[str, str]]:
    """Returns (pkgs by id, edges by id, direct dependency names, checksums by id)."""
    section = ""            # GEM | GIT | PATH | DEPENDENCIES | CHECKSUMS | ...
    remote_git = ""         # current GIT block url
    revision = ""           # current GIT block revision
    is_path = False         # current PATH block
    raw_specs: list[tuple[str, str, str, str, str, bool]] = []   # name, version, platform, git_url, git_ref, local
    cur_deps: dict[str, set[str]] = {}
    cur_name = ""
    direct: set[str] = set()
    checksums: dict[str, str] = {}
    for line in text.splitlines():
        if line and not line[0].isspace():
            section = line.strip()
            remote_git, revision, is_path = "", "", section == "PATH"
            cur_name = ""
            continue
        if section in ("GIT", "PATH"):
            s = line.strip()
            if s.startswith("remote:"):
                remote_git = s.split(":", 1)[1].strip() if section == "GIT" else ""
            elif s.startswith("revision:"):
                revision = s.split(":", 1)[1].strip()
        if section in ("GEM", "GIT", "PATH"):
            if (m := _SPEC.match(line)):
                cur_name = normalize(m.group(1))
                ver, plat = version_of(m.group(2)), platform_of(m.group(2))
                cur_deps.setdefault(f"{cur_name}@{ver}", set())
                raw_specs.append((cur_name, ver, plat, remote_git, revision, is_path))
            elif (m := _DEP.match(line)) and cur_name:
                ver = next((v for n, v, *_ in raw_specs if n == cur_name), "")
                cur_deps[f"{cur_name}@{ver}"].add(normalize(m.group(1)))
        elif section == "DEPENDENCIES":
            s = line.strip()
            if s:
                direct.add(normalize(s.split(" ", 1)[0].rstrip("!")))
        elif section == "CHECKSUMS":
            if (m := _CHECKSUM.match(line)):
                checksums[f"{normalize(m.group(1))}@{version_of(m.group(2))}"] = m.group(3).lower()
    pkgs: dict[str, Pkg] = {}
    for name, ver, plat, git_url, git_ref, local in raw_specs:
        pid = f"{name}@{ver}"
        pkgs[pid] = Pkg(name, ver, (), plat, git_url, git_ref if git_url else "",
                        checksums.get(pid, ""), local)
    # resolve each spec's dependency names to ids (one version per name in Bundler)
    by_name = {p.name: i for i, p in pkgs.items()}
    edges: dict[str, set[str]] = {}
    for pid, deps in cur_deps.items():
        if pid in pkgs:
            edges[pid] = {by_name[d] for d in deps if d in by_name and by_name[d] != pid}
    for pid, p in pkgs.items():
        kids = tuple(sorted(edges.get(pid, set())))
        pkgs[pid] = Pkg(p.name, p.version, kids, p.platform, p.git_url, p.git_ref, p.sha256, p.local)
    return pkgs, edges, direct, checksums


@lru_cache(maxsize=16)
def _load(root: str, mtime: float, gmtime: float) -> Lock | None:
    rootp = Path(root)
    try:
        text = (rootp / "Gemfile.lock").read_text(errors="replace")
    except OSError:
        return None
    pkgs, edge_sets, direct, _ = _parse_lock(text)
    if not pkgs:
        return None
    edges = {i: tuple(sorted(s)) for i, s in edge_sets.items()}
    by_name = {p.name: i for i, p in pkgs.items()}
    groups = _gemfile_groups(rootp)
    prod_roots, dev_roots = set(), set()
    if groups is not None:
        prod_names, dev_names = groups
        # DEPENDENCIES is the authoritative direct set; the Gemfile says which are dev
        direct = direct or (prod_names | dev_names)
        for n in direct:
            i = by_name.get(n)
            if i is None:
                continue
            (dev_roots if n in dev_names and n not in prod_names else prod_roots).add(i)
    elif direct:
        prod_roots = {by_name[n] for n in direct if n in by_name}
    lock = Lock(rootp, pkgs, edges, prod_roots, dev_roots - prod_roots)
    return lock


def load(repo: Path) -> Lock | None:
    repo = Path(repo).expanduser().resolve()
    lf = repo / "Gemfile.lock"
    if not lf.is_file() or lf.is_symlink():
        return None
    gf = repo / "Gemfile"
    return _load(str(repo), lf.stat().st_mtime, gf.stat().st_mtime if gf.is_file() else 0.0)


# gem distribution name -> the names its code is `require`d by and the top-level constants
# it defines, where they differ from a simple transform of the gem name. Exact names come
# from the gem's own source when pkgsrc fetches it; this covers the pre-pass without it.
_REQUIRES = {
    "activesupport": ["active_support"], "activerecord": ["active_record"],
    "activemodel": ["active_model"], "activejob": ["active_job"], "actionpack": ["action_pack", "action_controller"],
    "actionview": ["action_view"], "actionmailer": ["action_mailer"], "actioncable": ["action_cable"],
    "activestorage": ["active_storage"], "actionmailbox": ["action_mailbox"], "actiontext": ["action_text"],
    "rails": ["rails"], "railties": ["rails"], "rest-client": ["rest_client", "restclient"],
    "net-http": ["net/http"], "ruby-saml": ["onelogin/ruby-saml"], "rack-cors": ["rack/cors"],
    "rack-attack": ["rack/attack"], "faraday-net_http": ["faraday/net_http"], "sidekiq": ["sidekiq"],
    "json-jwt": ["json/jwt"], "omniauth-oauth2": ["omniauth/oauth2"], "sprockets-rails": ["sprockets/railtie"],
    "image_processing": ["image_processing"], "mini_magick": ["mini_magick"], "nio4r": ["nio4r"],
}
_CONSTANTS = {
    "activesupport": ["ActiveSupport"], "activerecord": ["ActiveRecord"], "activemodel": ["ActiveModel"],
    "actionpack": ["ActionPack", "ActionController", "ActionDispatch"], "actionview": ["ActionView"],
    "actionmailer": ["ActionMailer"], "activejob": ["ActiveJob"], "actioncable": ["ActionCable"],
    "activestorage": ["ActiveStorage"], "rest-client": ["RestClient"], "nokogiri": ["Nokogiri"],
    "rack-cors": ["Rack::Cors"], "ruby-saml": ["OneLogin"], "json-jwt": ["JSON::JWT"],
    "mini_magick": ["MiniMagick"], "image_processing": ["ImageProcessing"], "rexml": ["REXML"],
    "loofah": ["Loofah"], "sanitize": ["Sanitize"],
}


def require_names(name: str, repo: Path | None = None) -> list[str]:
    """Best-guess `require` paths for a gem: the table above, else the name and its
    `-`->`/` form (`foo-bar` -> `foo-bar`, `foo/bar`)."""
    n = normalize(name)
    if n in _REQUIRES:
        return _REQUIRES[n]
    out = [n]
    if "-" in n:
        out.append(n.replace("-", "/"))
    return out


def constants(name: str, repo: Path | None = None) -> list[str]:
    """Best-guess top-level constant(s) a gem defines: the table above, else CamelCase of
    the name parts (`foo_bar-baz` -> `FooBarBaz`, also `FooBar::Baz`)."""
    n = normalize(name)
    if n in _CONSTANTS:
        return _CONSTANTS[n]
    camel = lambda s: "".join(w.capitalize() for w in re.split(r"[_]+", s))  # noqa: E731
    parts = n.split("-")
    out = [camel("".join(parts))]
    if len(parts) > 1:
        out.append("::".join(camel(p) for p in parts))
    return [c for c in out if c]

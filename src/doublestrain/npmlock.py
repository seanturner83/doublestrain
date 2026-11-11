"""The app's npm-ecosystem lockfile, as package-lock.json v2/v3 data.

`load(repo)` reads the first lockfile the app has of `package-lock.json`, Bun's text
lockfile `bun.lock`, `pnpm-lock.yaml` and `yarn.lock`, converting the last three to the
package-lock shape, so every npm reader (osv, depgraph, inventory, and through depgraph
pkgsrc and the judges) works on Bun, pnpm and yarn projects too. The binary `bun.lockb`
(Bun < 1.2) is not read: `bun install --save-text-lockfile` writes a bun.lock.

bun.lock is JSON with trailing commas:

    {"lockfileVersion": 1,
     "workspaces": {"": {"name": "app", "devDependencies": {...}},
                    "web": {"name": "@app/web", "dependencies": {"react": "19.2.7"}}},
     "packages": {"react": ["react@19.2.7", "", {"dependencies": {...}}, "sha512-..."],
                  "@app/web": ["@app/web@workspace:web"],
                  "a/b": ["b@2.0.0", "", {}, "sha512-..."]}}

A `packages` key is the install path: `a/b` is `b` nested under `a`
(node_modules/a/node_modules/b), and a first segment that names a workspace package
nests under that workspace's directory (web/node_modules/b). The entry is
[name@version, registry URL ("" = npmjs), metadata, integrity]; an alias key keeps
its own name and the entry names the real package.

Conversion:
- workspace directories become package-lock workspace entries (`packages["web"]`, plus
  a `node_modules/@app/web` link), and the root workspace becomes `packages[""]`;
- registry packages get `version`, `resolved` (the npmjs tarball URL when the registry
  is ""), `integrity`, their dependency maps, and `dev`;
- git, file, link and tarball sources keep no `version`, so nothing queries OSV with
  them or fetches their source (the same as Cargo's git sources);
- `dev` is set the way npm sets it: a package is dev unless a workspace's
  dependencies, optionalDependencies or peerDependencies reach it. Bun lists packages
  that no workspace reaches (another platform's optional binaries, for example); those
  are kept as not dev, the conservative side.

pnpm-lock.yaml (lockfileVersion 6.0 / 6.1 / 9.0; read by `lockyaml`, a strict YAML subset):

    importers:
      .:   {dependencies: {next: {specifier: ^16.4.0, version: 16.4.4(react@19.0.0)}}}
      packages/ui: {dependencies: {left-pad: {specifier: 1.3.0, version: 1.3.0}}}
    packages:                                # v9: metadata, one per name@version
      next@16.4.4: {resolution: {integrity: sha512-...}, peerDependencies: {...}}
    snapshots:                               # v9: each peer-resolved instance's dependencies
      next@16.4.4(react@19.0.0): {dependencies: {'@next/env': 16.4.4, react: 19.0.0}}

`importers` are the workspaces (`.` = the root; a v6 lockfile without workspaces has
the root's dependency maps at the top level instead). A dependency's `version` names the
instance: v9 `name@version(peers)` in snapshots (an alias names `real@version` itself),
v6 `/name@version(peers)` in packages, which also hold the metadata and dependencies.
`link:<dir>` is a workspace when <dir> is an importer, else a linked directory.
Registry instances get `version`, `resolved` (the resolution's tarball, else the npmjs
URL) and `integrity`; file:, git and tarball-URL instances keep only `source`.

yarn.lock, classic v1 (`lockyaml.yarn_v1`): entries keyed by every `name@range` that
resolved to them, with `version`, `resolved` (`url#sha1`), `integrity` and dependency
blocks of `name range`. Registry entries (every range a plain semver range) get version,
resolved and integrity (the URL's sha1 when the entry has none); git/file/URL entries
keep only `source`. Workspaces aren't in a v1 lock: they come from package.json
`workspaces` globs, and a dependency on one by name is a link to it.

yarn.lock, Berry (v2+; YAML): `"next@npm:^16.4.0, next@npm:^16.4.4": {version: 16.4.4,
resolution: "next@npm:16.4.4", dependencies: {"@next/env": "npm:16.4.4"}, checksum: ...}`,
with `"app@workspace:."` entries for workspaces. `npm:` resolutions (and patches of
them) are registry packages with `version` but NO integrity or resolved: `checksum` is a
hash of yarn's own cache zip, not of the npm tarball, so pkgsrc verifies those against
the registry's integrity instead. Other protocols (`link:`, `portal:`, `file:`, git,
URLs) keep only `source`. A dependent's entry keeps the range it asked for even when
package.json `resolutions` forced another, so a range with no entry is looked up again
through them; yarn's builtin compat patches (typescript, resolve, fsevents) replace the
original they patch, and an original only a patch uses is dropped.

For yarn, a workspace's direct and dev dependencies come from its package.json (yarn.lock
doesn't record which are dev); its lock entry only says where they resolve.

pnpm and yarn locks are graphs, not install trees, so `_place` lays them out the way npm
would: importers' direct dependencies are hoisted to node_modules/<name> (the root's
first, then the version most workspaces ask for), then breadth-first every package's dependencies are hoisted when nobody
holds that name yet, or nested under the dependent when another version does. Every
dependent then `resolve`s exactly the instance its lock entry names, and each entry's
dependency map (name -> locked version or range) is kept for depgraph's chains.
"""
from __future__ import annotations

import base64
import json
import os
import posixpath
from collections import Counter, deque
from pathlib import Path
from urllib.parse import unquote

from . import lockyaml

ROOT = ""
REGISTRY = "https://registry.npmjs.org"
_PROD = ("dependencies", "optionalDependencies", "peerDependencies")
_DEP_FIELDS = (*_PROD, "devDependencies")


PLACE_FLOOR = 100_000        # _place refuses a layout with more package copies than this (or 20x the nodes)
LOCKFILES = ("package-lock.json", "bun.lock", "pnpm-lock.yaml", "yarn.lock")


def find(repo: Path) -> Path | None:
    """The lockfile `load` reads: the first of LOCKFILES that `repo` has."""
    for name in LOCKFILES:
        if (Path(repo) / name).is_file():
            return Path(repo) / name
    return None


def _read(path: Path) -> str:
    """A lockfile's text, refusing one past SSVC_MAX_LOCKFILE_MB (default 256): it comes from a
    repository we don't control, and real ones (cal.com's 1.5 MB yarn.lock, large monorepos'
    tens-of-MB package-locks) are far below that."""
    cap = float(os.environ.get("SSVC_MAX_LOCKFILE_MB", "256")) * 1024 * 1024
    if path.stat().st_size > cap:
        raise ValueError(f"{path.name}: {path.stat().st_size >> 20} MiB is over the lockfile cap "
                         f"(SSVC_MAX_LOCKFILE_MB={cap / 1048576:g})")
    return path.read_text()


def load(repo: Path) -> dict | None:
    """package-lock.json data for the app at `repo`, or None if it has no npm lockfile."""
    path = find(repo)
    if path is None:
        return None
    if path.name == "bun.lock":
        return from_bun(loads(_read(path)))
    if path.name == "pnpm-lock.yaml":
        return from_pnpm(pnpm_document(_read(path)), Path(repo))
    if path.name == "yarn.lock":
        return from_yarn(_read(path), Path(repo))
    return json.loads(_read(path))


def pnpm_document(text: str) -> dict:
    """The lockfile document of a pnpm-lock.yaml. pnpm 10 can write the package manager's
    own lock as a first document before a `---`; the app's is the last one."""
    docs = [d for d in lockyaml.loads_all(text) if isinstance(d, dict) and "lockfileVersion" in d]
    if not docs:
        raise ValueError("pnpm-lock.yaml: no lockfileVersion")
    return docs[-1]


def loads(text: str) -> dict:
    """Parse bun.lock: JSON that allows a comma before `}` or `]`."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\":
                out.append(text[i + 1])
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif c == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j >= n or text[j] not in "}]":
                out.append(c)
        else:
            out.append(c)
        i += 1
    return json.loads("".join(out))


def _segments(key: str) -> list[str]:
    """`@s/a/b/@t/c` -> ['@s/a', 'b', '@t/c']."""
    parts, out = key.split("/"), []
    while parts:
        p = parts.pop(0)
        out.append(f"{p}/{parts.pop(0)}" if p.startswith("@") and parts else p)
    return out


def _split_spec(spec: str) -> tuple[str, str]:
    """`@s/a@1.0.0` -> ('@s/a', '1.0.0'); the version part may itself hold `:` or `@`."""
    i = spec.find("@", 1)
    return (spec, "") if i < 0 else (spec[:i], spec[i + 1:])


def _tarball(name: str, version: str) -> str:
    return f"{REGISTRY}/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz"


def from_bun(lock: dict) -> dict:
    """Convert parsed bun.lock data to package-lock.json v3 data (see the module doc)."""
    workspaces = lock.get("workspaces") or {}
    ws_dir = {w.get("name"): d for d, w in workspaces.items() if d and w.get("name")}
    pkgs: dict[str, dict] = {}
    for d, w in workspaces.items():
        entry = {k: w[k] for k in ("name", "version", *_DEP_FIELDS) if k in w}
        pkgs[d] = entry
        if d:
            pkgs[f"node_modules/{w['name']}"] = {"resolved": d, "link": True}
    pkgs.setdefault(ROOT, {})

    for key, value in (lock.get("packages") or {}).items():
        if not isinstance(value, list) or not value:
            continue
        segs = _segments(key)
        if len(segs) > 1 and segs[0] in ws_dir:
            path = ws_dir[segs[0]] + "".join(f"/node_modules/{s}" for s in segs[1:])
        else:
            path = "/".join(f"node_modules/{s}" for s in segs)
        name, spec = _split_spec(value[0])
        if spec.startswith("workspace:"):
            continue                                   # the link above stands for it
        meta = value[2] if len(value) > 2 and isinstance(value[2], dict) else {}
        entry: dict = {k: meta[k] for k in (*_PROD, "os", "cpu") if k in meta}
        if name != segs[-1]:
            entry["name"] = name                       # alias: the key keeps the alias name
        if ":" in spec or not spec:                    # git, github, file, link, tarball URL
            entry["source"] = spec or value[0]
        else:
            entry["version"] = spec
            registry = value[1] if len(value) > 1 and isinstance(value[1], str) else ""
            entry["resolved"] = registry or _tarball(name, spec)
            if len(value) > 3 and isinstance(value[3], str):
                entry["integrity"] = value[3]
        pkgs[path] = entry

    return _finish(pkgs, "bun.lock")


def _finish(pkgs: dict, source: str) -> dict:
    """Mark `dev` the way npm does (see the module doc) and wrap as lockfile v3 data."""
    own = set(workspace_dirs(pkgs))
    runtime, anything = _reached(pkgs, own, _PROD), _reached(pkgs, own, _DEP_FIELDS)
    for path in anything - runtime:
        pkgs[path]["dev"] = True
    return {"lockfileVersion": 3, "packages": pkgs, "_source": source}


def resolve(pkgs: dict, from_path: str, dep: str) -> str | None:
    """Node's lookup: the nearest node_modules/<dep> walking up from `from_path`."""
    base = from_path
    while True:
        cand = f"{base}/node_modules/{dep}" if base else f"node_modules/{dep}"
        if cand in pkgs:
            return cand
        if not base:
            return None
        i = base.rfind("/node_modules/")
        base = base[:i] if i >= 0 else ""


def _reached(pkgs: dict, roots: set[str], root_fields: tuple[str, ...]) -> set[str]:
    """Install paths reached from the `root_fields` dependencies of `roots`, then through
    each package's production dependencies (a dependency's devDependencies aren't installed)."""
    seen: set[str] = set()
    q: deque[str] = deque()

    def visit(frm: str, deps) -> None:
        for dep in deps or {}:
            if (c := resolve(pkgs, frm, dep)) and c not in seen:
                seen.add(c)
                q.append(c)

    for r in roots:
        for f in root_fields:
            visit(r, pkgs.get(r, {}).get(f))
    while q:
        p = q.popleft()
        m = pkgs[p]
        if m.get("link"):                              # a workspace depending on a workspace
            target = m.get("resolved", "")
            if target in pkgs and target not in seen:
                seen.add(target)
                q.append(target)
            continue
        for f in _PROD:
            visit(p, m.get(f))
    return {p for p in seen if "node_modules/" in p and not pkgs[p].get("link")}


def workspace_dirs(pkgs: dict) -> list[str]:
    """The app's own packages: the root and every workspace directory."""
    return [p for p, m in pkgs.items()
            if p == ROOT or ("node_modules/" not in p and not m.get("link"))]


# --- pnpm and yarn: a lockfile graph, placed as an npm install tree -------------------------
#
# Both converters build
#   importers: {dir: (package-lock workspace entry, {dep name: node id})}
#   nodes:     {node id: (package-lock entry minus its path, real name, {dep name: node id})}
# with ("ws", dir) as the node id of a workspace, and `_place` lays that graph out the
# way npm would install it.

_IMPORTER_FIELDS = ("dependencies", "devDependencies", "optionalDependencies")
_PNPM_VERSIONS = ("6.0", "6.1", "9.0")


def _on_path(at: dict, path: str) -> set:
    """The nodes installed at `path` and at each install path it is nested in."""
    out = set()
    while "node_modules/" in path:
        if path in at:
            out.add(at[path])
        i = path.rfind("/node_modules/")
        path = path[:i] if i >= 0 else ""
    return out


def _place(importers: dict, nodes: dict, ws_names: dict, factor: int = 20) -> dict:
    """package-lock `packages` for the graph: workspace links first, then importers' direct
    dependencies (the root's, then the version most workspaces ask for, then each
    importer's own), then breadth-first through the packages. A
    dependency the dependent already resolves to the node it locked is left alone; one
    nobody holds is hoisted to node_modules/<name>; one where another version is in the
    way is nested under the dependent itself, which `resolve` looks in first. So hoisted
    versions are the ones importers ask for, and every dependent resolves what it locked.
    A node already on the dependent's own path (a cycle) is not nested again.

    Nodes no importer reaches (a yarn v1 workspace whose package.json is missing, a lock
    out of step with package.json) are still kept, so they are still scanned: hoisted
    when their name is free, else under node_modules/.unreached<k>/; nothing resolves them."""
    pkgs = {d: dict(e) for d, (e, _) in importers.items()}
    pkgs.setdefault(ROOT, {})
    at: dict[str, object] = {}
    placed: set = set()
    q: deque[str] = deque()

    limit = max(PLACE_FLOOR, factor * len(nodes))   # a crafted lattice of conflicting versions can
                                                # multiply nested copies; real locks stay far below

    def put(path: str, name: str, nid) -> None:
        if len(at) >= limit:
            raise ValueError(f"lockfile lays out more than {limit} package copies; refusing it")
        at[path] = nid
        placed.add(nid)
        if isinstance(nid, tuple) and nid[0] == "ws":
            pkgs[path] = {"resolved": nid[1], "link": True}
            return
        entry, real, _ = nodes[nid]
        pkgs[path] = {"name": real, **entry} if real != name else dict(entry)
        q.append(path)

    def need(frm: str, name: str, nid) -> None:
        found = resolve(at, frm, name)
        if found is not None and at[found] == nid:
            return
        path = f"{frm}/node_modules/{name}" if found is not None and frm else f"node_modules/{name}"
        if path in at or nid in _on_path(at, frm):
            return
        put(path, name, nid)

    def drain() -> None:
        while q:
            p = q.popleft()
            for name, nid in nodes[at[p]][2].items():
                need(p, name, nid)

    for d, name in sorted(ws_names.items()):
        if d and f"node_modules/{name}" not in at:
            put(f"node_modules/{name}", name, ("ws", d))
    # the root's own dependencies take the top level, then the version most workspaces ask for
    for name, nid in importers.get(ROOT, ({}, {}))[1].items():
        need(ROOT, name, nid)
    votes = Counter((name, nid) for d, (_, edges) in importers.items() if d for name, nid in edges.items())
    for (name, nid), _ in sorted(votes.items(), key=lambda kv: -kv[1]):
        if f"node_modules/{name}" not in at:
            put(f"node_modules/{name}", name, nid)
    for d in sorted(importers, key=lambda d: (d != ROOT, d)):
        for name, nid in importers[d][1].items():
            need(d, name, nid)
    drain()
    k = 0
    for nid, (_, real, _) in nodes.items():
        if nid not in placed:
            path = f"node_modules/{real}"
            if path in at:
                k += 1
                path = f"node_modules/.unreached{k}/node_modules/{real}"
            put(path, real, nid)
            drain()
    return pkgs


def _package_json(repo: Path | None, d: str) -> dict:
    if repo is None:
        return {}
    try:
        data = json.loads((Path(repo) / d / "package.json").read_text())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _rel(base: str, target: str) -> str:
    d = posixpath.normpath(posixpath.join(base, target))
    return "" if d == "." else d


def _strip_peers(ref: str) -> str:
    """`16.4.4(react-dom@19.0.0)(react@19.0.0)` -> `16.4.4`."""
    i = ref.find("(")
    return ref if i < 0 else ref[:i]


def _plain_range(r: str) -> bool:
    """A registry version or range: no protocol (`file:`, `git+https:`) or path/URL."""
    return ":" not in r and "/" not in r


def _named(entry: dict, name: str | None) -> dict:
    return {"name": name, **entry} if name else entry


def from_pnpm(doc: dict, repo: Path | None = None) -> dict:
    """Convert parsed pnpm-lock.yaml data (lockfileVersion 6.0, 6.1 or 9.0) to
    package-lock.json v3 data (see the module doc)."""
    ver = str(doc.get("lockfileVersion", ""))
    if ver not in _PNPM_VERSIONS:
        raise ValueError(f"pnpm-lock.yaml: lockfileVersion {ver!r} is not supported (6.0, 6.1, 9.0)")
    v9 = ver == "9.0"
    packages = doc.get("packages") or {}
    snapshots = (doc.get("snapshots") or {}) if v9 else packages
    raw = doc.get("importers") or {".": {f: doc[f] for f in _IMPORTER_FIELDS if f in doc}}
    dirs = {_rel("", d) for d in raw}
    ws_names = {d: n for d in dirs if isinstance(n := _package_json(repo, d).get("name"), str)}
    nodes: dict = {}

    def target(frm: str, name: str, ref) -> object:
        if not isinstance(ref, str):
            raise ValueError(f"pnpm-lock.yaml: {name}: version {ref!r} is not a string")
        if ref.startswith("link:"):
            d = _rel(frm, ref[5:])
            if d in dirs:
                if d:
                    ws_names.setdefault(d, name)
                return ("ws", d)
            nodes.setdefault(("link", d), ({"source": ref}, name, {}))
            return ("link", d)
        keys = (f"{name}@{ref}", ref) if v9 else (ref if ref.startswith("/") else f"/{name}@{ref}", ref)
        for key in keys:
            if key in snapshots:
                return key
        raise ValueError(f"pnpm-lock.yaml: {name} {ref} has no {'snapshots' if v9 else 'packages'} entry")

    for key, snap in snapshots.items():
        snap = snap or {}
        base = _strip_peers(key)
        meta = packages.get(base) if v9 else snap
        if meta is None:
            raise ValueError(f"pnpm-lock.yaml: snapshot {key} has no packages entry")
        if v9 or base.startswith("/"):
            name, ref = _split_spec(base.lstrip("/"))
        else:                                          # v6 git / tarball / file: keys
            name, ref = meta.get("name"), base
        if not name or not ref:
            raise ValueError(f"pnpm-lock.yaml: cannot read a name and version from {key!r}")
        res = meta.get("resolution") or {}
        dep_fields = [f for f in ("dependencies", "optionalDependencies") if snap.get(f)]
        entry: dict = {f: {d: _strip_peers(str(v)) for d, v in snap[f].items()} for f in dep_fields}
        entry.update({k: meta[k] for k in ("peerDependencies", "os", "cpu") if k in meta})
        if _plain_range(ref) and not {"type", "directory", "repo", "commit"} & set(res):
            entry["version"] = ref
            entry["resolved"] = res.get("tarball") or _tarball(name, ref)
            if res.get("integrity"):
                entry["integrity"] = res["integrity"]
        else:
            entry["source"] = ref
        nodes[key] = (entry, name, {d: target("", d, v) for f in dep_fields for d, v in snap[f].items()})

    importers = {}
    for d0, imp in raw.items():
        d, entry, edges = _rel("", d0), {}, {}
        for f in _IMPORTER_FIELDS:
            for dep, spec in ((imp or {}).get(f) or {}).items():
                if not isinstance(spec, dict) or "version" not in spec:
                    raise ValueError(f"pnpm-lock.yaml: importer {d0!r}: {dep} has no {{specifier, version}}")
                entry.setdefault(f, {})[dep] = str(spec.get("specifier", spec["version"]))
                edges[dep] = target(d, dep, spec["version"])
        importers[d] = (entry, edges)
    importers = {d: (_named(e, ws_names.get(d)), x) for d, (e, x) in importers.items()}
    return _finish(_place(importers, nodes, ws_names), "pnpm-lock.yaml")


def from_yarn(text: str, repo: Path | None = None) -> dict:
    """Convert a yarn.lock, classic (v1) or Berry (v2+), to package-lock.json v3 data."""
    if any(ln.startswith("__metadata:") for ln in text.splitlines()):
        return _from_berry(text, repo)
    if "# yarn lockfile v1" not in text:
        raise ValueError("yarn.lock: neither a classic (v1) nor a Berry lockfile")
    return _from_yarn_v1(text, repo)


def _yarn_importers(repo: Path | None, dirs: list[str], ws_names: dict, lookup,
                    fallback: dict | None = None) -> dict:
    """Importers for yarn: each workspace's package.json dependency fields, with edges
    from `lookup(dir, name, range)` (None = not in the lock, left out). A workspace with
    no package.json falls back to its lock dependencies (`fallback[dir]`) as production."""
    importers = {}
    for d in dirs:
        pj = _package_json(repo, d)
        fields = {f: {k: str(v) for k, v in pj[f].items()} for f in _IMPORTER_FIELDS if isinstance(pj.get(f), dict)}
        if not pj and fallback and fallback.get(d):
            fields = {"dependencies": dict(fallback[d])}
        edges = {dep: t for f in fields for dep, r in fields[f].items() if (t := lookup(d, dep, r)) is not None}
        importers[d] = (_named(fields, ws_names.get(d)), edges)
    return importers


def _yarn_workspaces(repo: Path | None) -> list[str]:
    """The root and the directories its package.json `workspaces` globs match."""
    out = [ROOT]
    if repo is None:
        return out
    pats = _package_json(repo, ROOT).get("workspaces") or []
    if isinstance(pats, dict):
        pats = pats.get("packages") or []
    for pat in pats:
        if not isinstance(pat, str) or pat.startswith(("!", "/")) or ".." in pat:
            continue
        for p in sorted(Path(repo).glob(pat.removeprefix("./"))):
            rel = p.relative_to(repo)
            if (p / "package.json").is_file() and "node_modules" not in rel.parts and rel.as_posix() not in out:
                out.append(rel.as_posix())
    return out


def _sha1_sri(hexdigest: str) -> str:
    """yarn v1's `resolved ...#<sha1 hex>` as an SRI string, for entries with no integrity."""
    if len(hexdigest) != 40 or any(c not in "0123456789abcdef" for c in hexdigest):
        return ""
    return "sha1-" + base64.b64encode(bytes.fromhex(hexdigest)).decode()


def _from_yarn_v1(text: str, repo: Path | None) -> dict:
    entries = lockyaml.yarn_v1(text)
    index: dict[str, str] = {}                         # descriptor -> its entry's first descriptor
    for descs, _ in entries:
        for dsc in descs:
            if dsc in index:
                raise ValueError(f"yarn.lock: {dsc} is in two entries")
            index[dsc] = descs[0]
    nodes = {}
    for descs, body in entries:
        name, ranges = _split_spec(descs[0])[0], []
        for dsc in descs:
            r = _split_spec(dsc)[1]
            if r.startswith("npm:"):                   # alias@npm:real@range, or name@npm:range
                inner = r[4:]
                if "@" in inner[1:]:
                    name, r = _split_spec(inner)
                else:
                    r = inner
            ranges.append(r)
        version = body.get("version")
        if not isinstance(version, str):
            raise ValueError(f"yarn.lock: {descs[0]} has no version")
        dep_fields = [f for f in ("dependencies", "optionalDependencies") if isinstance(body.get(f), dict)]
        entry: dict = {f: dict(body[f]) for f in dep_fields}
        url, _, frag = str(body.get("resolved") or "").partition("#")
        if all(_plain_range(r) for r in ranges):
            entry["version"] = version
            if url:
                entry["resolved"] = url
            if integrity := body.get("integrity") or _sha1_sri(frag):
                entry["integrity"] = integrity
        else:
            entry["source"] = body.get("resolved") or _split_spec(descs[0])[1]
        edges = {}
        for f in dep_fields:
            for dep, r in body[f].items():
                if f"{dep}@{r}" not in index:
                    raise ValueError(f"yarn.lock: {descs[0]} depends on {dep}@{r}, which has no entry")
                edges[dep] = index[f"{dep}@{r}"]
        nodes[descs[0]] = (entry, name, edges)

    dirs = _yarn_workspaces(repo)
    ws_names = {d: n for d in dirs if isinstance(n := _package_json(repo, d).get("name"), str)}
    by_name = {n: d for d, n in ws_names.items() if d}

    def lookup(d: str, dep: str, r: str):
        if f"{dep}@{r}" in index:
            return index[f"{dep}@{r}"]
        return ("ws", by_name[dep]) if dep in by_name else None

    return _finish(_place(_yarn_importers(repo, dirs, ws_names, lookup), nodes, ws_names), "yarn.lock")


def _berry_range(r: str) -> str:
    """`npm:^16.4.0` -> `^16.4.0` (an alias `npm:real@range` is kept whole)."""
    return r[4:] if r.startswith("npm:") and "@" not in r[5:] else r


def _berry_registry(ref: str) -> bool:
    """`npm:16.4.4`, or a patch of one (`patch:resolve@npm%3A1.22.8#~builtin<compat/resolve>`)."""
    if ref.startswith("npm:"):
        return True
    if ref.startswith("patch:"):
        return _split_spec(unquote(ref[6:].split("#", 1)[0]))[1].startswith("npm:")
    return False


def _berry_resolutions(repo: Path | None) -> dict:
    """Root package.json `resolutions` as {(parent or None, name, range or None): forced
    range}. Berry keys an overridden entry by the forced descriptor, while the dependent's
    entry keeps the range it asked for, so a dependency not in the lock is looked up again
    through these. `a/b/name` is scoped by its immediate parent `b`; `**/name` is not."""
    out = {}
    for key, forced in (_package_json(repo, ROOT).get("resolutions") or {}).items():
        if not isinstance(forced, str):
            continue
        segs = _segments(key)
        name, rng = _split_spec(segs[-1])
        parent = _split_spec(segs[-2])[0] if len(segs) > 1 and segs[-2] != "**" else None
        out[(parent, name, rng or None)] = forced
    return out


def _from_berry(text: str, repo: Path | None) -> dict:
    docs = lockyaml.loads_all(text)
    if len(docs) != 1 or not isinstance(docs[0], dict):
        raise ValueError("yarn.lock: expected one YAML mapping")
    lock = {k: v for k, v in docs[0].items() if k != "__metadata"}
    index: dict[str, str] = {}                         # descriptor -> resolution
    ws_dir: dict[str, str] = {}                        # workspace resolution -> directory
    for key, body in lock.items():
        if not isinstance(body, dict) or not isinstance(body.get("resolution"), str):
            raise ValueError(f"yarn.lock: {key} has no resolution")
        for dsc in key.split(","):
            index[dsc.strip()] = body["resolution"]
        ref = _split_spec(body["resolution"])[1]
        if ref.startswith("workspace:"):
            ws_dir[body["resolution"]] = _rel("", ref[len("workspace:"):])
    for dsc, res in list(index.items()):
        # a patch from a relative path is keyed with the workspace that declared it
        # (`dayjs@patch:dayjs@npm%3A1.11.4#./x.patch::locator=app%40workspace%3A.`), but
        # dependents and resolutions name it without the locator
        if "::locator=" in dsc:
            index.setdefault(dsc.split("::locator=", 1)[0], res)

    overrides = _berry_resolutions(repo)
    # yarn applies its builtin compat patches (typescript, resolve, fsevents) itself: the
    # dependent's descriptor names the original, but the patched entry is what's installed
    builtin = {unquote(_split_spec(res)[1][6:].split("#", 1)[0]): res for res in
               (b["resolution"] for b in lock.values()) if _split_spec(res)[1].startswith("patch:")
               and "builtin<" in res}

    def dep_target(parent: str, dep: str, r: str):
        keys = ((parent, dep, _berry_range(r)), (parent, dep, None), (None, dep, _berry_range(r)), (None, dep, None))
        forced = next((overrides[k] for k in keys if k in overrides), None)
        for rng in (r, *([forced] if forced else [])):
            for k in (f"{dep}@{rng}", f"{dep}@npm:{rng}"):   # lockfile v4 ranges carry no `npm:`
                if k in index:
                    res = builtin.get(index[k], index[k])
                    return ("ws", ws_dir[res]) if res in ws_dir else res
        raise ValueError(f"yarn.lock: no entry for {dep}@{r}")

    nodes, ws_names, ws_edges, ws_deps = {}, {}, {}, {}
    for body in lock.values():
        res = body["resolution"]
        name, ref = _split_spec(res)
        deps = {d: str(r) for d, r in (body.get("dependencies") or {}).items()}
        edges = {d: dep_target(name, d, r) for d, r in deps.items()}
        if res in ws_dir:
            d = ws_dir[res]
            ws_names[d], ws_edges[d] = name, edges
            ws_deps[d] = {k: _berry_range(r) for k, r in deps.items()}
            continue
        entry: dict = {"dependencies": {k: _berry_range(r) for k, r in deps.items()}} if deps else {}
        if isinstance(body.get("peerDependencies"), dict):
            entry["peerDependencies"] = dict(body["peerDependencies"])
        if _berry_registry(ref):
            if not isinstance(body.get("version"), str):
                raise ValueError(f"yarn.lock: {res} has no version")
            entry["version"] = body["version"]         # no integrity: `checksum` is yarn's cache hash
        else:
            entry["source"] = ref
        nodes[res] = (entry, name, edges)
    if ROOT not in ws_edges:
        raise ValueError("yarn.lock: no root workspace entry (@workspace:.)")
    # a patched package's unpatched original is locked only so the patch can be applied:
    # it isn't installed unless something depends on it as well
    used = {t for edges in (*ws_edges.values(), *(e for _, _, e in nodes.values())) for t in edges.values()}
    for res in list(nodes):
        ref = _split_spec(res)[1]
        if ref.startswith("patch:"):
            base = unquote(ref[6:].split("#", 1)[0])
            if base in nodes and base not in used:
                del nodes[base]

    dirs = sorted(ws_edges, key=lambda d: (d != ROOT, d))
    ws_names = {d: _package_json(repo, d).get("name") or n for d, n in ws_names.items()}
    importers = _yarn_importers(repo, dirs, ws_names, lambda d, dep, r: None, ws_deps)
    # place everything the lock says a workspace depends on, whatever package.json says
    importers = {d: (entry, ws_edges[d]) for d, (entry, _) in importers.items()}
    return _finish(_place(importers, nodes, ws_names), "yarn.lock")

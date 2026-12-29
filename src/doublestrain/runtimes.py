"""runtimes: the runtime the app runs on, and the advisories against it.

A lockfile lists libraries; a bug in the interpreter, the JVM or the image's sshd is in none of
them, so OSV never matches it (Ruby2Shell CVE-2026-132825, Java4Shell CVE-2026-114938, PHP's
November release, SSHole CVE-2026-123158). This reads each runtime's version from the repo,
statically (text only; nothing is built, run or pulled), and matches it against
`runtime_advisories.toml`, curated from the vendors' advisories.

Ruby, PHP and Java: the production image's version wins (it is what runs):
  1. a production Dockerfile's FROM <image>:<tag> (ruby, php, eclipse-temurin, openjdk, tomcat's
     jre17, ...), ARG defaults substituted; a stage built on another takes its base's image.
     The final image's own chain ranks first, a root Dockerfile before one nested deeper.
  2. a version build arg (RUBY_VERSION, PHP_VERSION, JAVA_VERSION) or a source-tarball URL, in
     an image that builds the runtime itself
  3. the repo's files: Gemfile.lock RUBY VERSION, .ruby-version, .tool-versions, .java-version,
     .sdkmanrc; then the build's target, which only bounds the runtime (composer's
     config.platform.php, pom/gradle's release level), read as a floating line
A tag without a full x.y.z (ruby:3.3, eclipse-temurin:17-jre) floats: the image has whatever
was current when it was built, so `exact` is False and the match says what would clear it.
Dev/test Dockerfiles and devcontainers are skipped (imagedeps' rules).

OpenSSH: an Alpine (musl) production image that `apk add`s openssh. Its version is whatever
apk resolved at build time, so the row is always floating on the image's Alpine branch.

Reachability. An advisory may name dependencies that reach it in their default configuration
(Rails and Sinatra for Ruby2Shell, java-jwt for Java4Shell): a production dependency on one
makes the row reachable by rule (`reach_source` "runtime-rule"), with no model asked. For
SSHole the rule is the image's own config: a password set and PasswordAuthentication not
turned off. A condition the advisory needs that the image rules out (Java4Shell's x86-64
AVX-512 host can't be read from a repo; PHP-FPM's smuggling needs FPM) is stated in the row,
and only a production image that names another SAPI drops it. Everything else goes to the
judges with the advisory's symbols; a runtime not_reachable never settles alone
(`judges.usage.nr_held`), and no package source is fetched for a runtime (`pkgsrc.for_query`).
"""
from __future__ import annotations

import functools
import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .approots import _dockerfiles
from .imagedeps import _DEVFILE, _stages, _subst, _target

ADVISORIES = Path(__file__).with_name("runtime_advisories.toml")


@dataclass
class Runtime:
    name: str                   # "ruby" | "php" | "java" | "openssh"
    version: str                # "3.2.2", "3.3" (floating), "" (unknown); openssh: the Alpine branch
    exact: bool                 # a full x.y.z pin
    source: str                 # where it was read: "docker/Dockerfile: FROM ruby:3.2.2-slim"
    others: list[str] = field(default_factory=list)   # the other places that name a version
    variant: str = ""           # php: the SAPI the image names (fpm | apache | cli | frankenphp); java: openj9
    facts: dict = field(default_factory=dict)         # openssh: what the image's config says


_VER = re.compile(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?")


def _version(s: str, prefix: str = "") -> tuple[str, bool]:
    """('3.2.2', True) from '3.2.2p53' / '3.2.2-slim' / 'ruby-3.2.2' / '21.0.5_11-jre';
    ('3.3', False); ('', False)."""
    s = s.strip().strip("\"'")
    s = re.sub(rf"^(?:{prefix}|open-|temurin-|zulu-|corretto-)", "", s) if prefix else s
    m = _VER.match(s)
    if not m:
        return "", False
    parts = [p for p in m.groups() if p is not None]
    return ".".join(parts), len(parts) >= 3


# --- image names -> (runtime version, exact, variant) ------------------------------
# A registry/namespace prefix is allowed on every name. Not devcontainers (development images).

_PFX = r"^(?:[\w.-]+(?::\d+)?/)*"
_RUBY_IMG = re.compile(_PFX + r"(?:ruby|ruby-jemalloc)$")
_PHP_IMG = re.compile(_PFX + r"(?:php|php-fpm|php-apache)$")
_FRANKEN = re.compile(_PFX + r"frankenphp$")
_JAVA_IMG = re.compile(_PFX + r"(?:eclipse-temurin|openjdk|amazoncorretto|zulu-openjdk[\w-]*|ibm-semeru-runtimes"
                       r"|liberica-openj(?:dk|re)[\w-]*|sapmachine|ubi\d*-openjdk-\d+[\w-]*|openjdk-\d+[\w-]*)$")
_JAVA_HOST = re.compile(_PFX + r"(?:tomcat|maven|gradle|jetty|wildfly)$")     # the JDK is in the tag
_DISTROLESS_JAVA = re.compile(_PFX + r"java(\d+)(?:-[\w-]+)?$")


def _split(base: str) -> tuple[str, str]:
    ref = base.split("@")[0]
    return ref.rsplit(":", 1) if ":" in ref.rsplit("/", 1)[-1] else (ref, "")


def _php_variant(tag: str) -> str:
    for v in ("fpm", "apache", "zts", "cli"):
        if re.search(rf"(?:^|[-.]){v}(?:$|[-.])", tag):
            return v
    return "cli" if re.fullmatch(r"[\d.]+(?:-(?:alpine|bookworm|bullseye|trixie)[\d.]*)?", tag or "x") else ""


def image_runtime(name: str, base: str) -> tuple[str, bool, str] | None:
    """(version, exact, variant) the FROM image names for runtime `name`, or None when it
    isn't that runtime's image. A tag that names no version (ruby:alpine3.17, a bare `php`) is
    ('', False, ...): whatever was latest."""
    image, tag = _split(base)
    image = image.lower()
    if name == "ruby" and _RUBY_IMG.match(image):
        return (*_version(tag), "") if tag else ("", False, "")
    if name == "php":
        if _PHP_IMG.match(image):
            variant = "fpm" if image.endswith("php-fpm") else "apache" if image.endswith("php-apache") else _php_variant(tag)
            return (*_version(tag), variant) if tag else ("", False, "cli")
        if _FRANKEN.match(image):
            m = re.search(r"php(\d[\d.]*)", tag)
            return (*(_version(m.group(1)) if m else ("", False)), "frankenphp")
    if name == "java":
        if _JAVA_IMG.match(image):
            # IBM Semeru runs the OpenJ9 VM, not HotSpot: a HotSpot bug (Java4Shell's intrinsic) isn't in it
            vm = "openj9" if "semeru" in image or "openj9" in (tag or "") else ""
            if (m := re.search(r"openjdk-(\d+)", image)) and not _VER.match(tag or ""):
                return m.group(1), False, vm
            return (*_version(tag, "jdk-?|jre-?"), vm) if tag else ("", False, vm)
        if (m := _DISTROLESS_JAVA.search(image)) and "distroless" in image:
            return m.group(1), False, ""
        if _JAVA_HOST.match(image):
            m = re.search(r"(?:jre|jdk|temurin-|corretto-|openjdk-?)(\d+(?:\.\d+)*)", tag)
            return (*_version(m.group(1)), "") if m else ("", False, "")
    return None


_ARGS = {"ruby": ("RUBY_VERSION",), "php": ("PHP_VERSION",), "java": ("JAVA_VERSION", "JDK_VERSION", "JRE_VERSION")}
_TARBALL = {"ruby": re.compile(r"\bruby-(\d+\.\d+\.\d+)\.tar\b"),
            "php": re.compile(r"\bphp-(\d+\.\d+\.\d+)\.tar\b"),
            "java": re.compile(r"OpenJDK\d+U-j(?:dk|re)_\w+?_(\d+(?:\.\d+)+)")}
_VAR = re.compile(r"\$(?:\{([A-Za-z_]\w*)(:?-[^}]*)?\}|([A-Za-z_]\w*))")     # a default only in braces


def _resolved(raw: str, args: dict) -> str | None:
    """`raw` with build args substituted, or None when one has no default (set at build time)."""
    if any(not args.get(m.group(1) or m.group(3)) and not m.group(2) for m in _VAR.finditer(raw)):
        return None
    return _subst(raw, args)


def _prod_dockerfiles(repo: Path):
    """(path relative to repo, global ARGs, stages, indexes of the final image's chain)."""
    for df in _dockerfiles(repo):
        rel = df.relative_to(repo)
        if (_DEVFILE.search(df.name.replace("Dockerfile", ""))
                or any(_DEVFILE.search(p) or p == ".devcontainer" for p in rel.parts[:-1])):
            continue
        try:
            glob_args, stages = _stages(df.read_text(errors="replace"))
        except OSError:
            continue
        yield rel, glob_args, stages, set(_target(stages))


def _lower(args: dict) -> dict:
    # _stages lowercases FROM (stage names match case-blind), so its ${VAR}s too
    return {**args, **{k.lower(): v for k, v in args.items()}}


def _stage_args(glob_args: dict, ins) -> list[tuple[str, str]]:
    vals = []
    for kw, rest in ins:
        if kw in ("ARG", "ENV"):
            for k, v in re.findall(r"([A-Za-z_]\w*)(?:=(\"[^\"]*\"|\S+))?", rest):
                vals.append((k, v.strip("\"'") if v else glob_args.get(k, "")))
    return vals


def _from_dockerfiles(repo: Path, name: str) -> list[tuple[str, bool, str, str]]:
    """(version, exact, source, variant) per production image that names runtime `name`:
    the final image's own chain first, then other stages (a builder: maven:3-eclipse-temurin-21);
    a root Dockerfile before one nested deeper (a library's own image: Danbooru's lib/dtext_rb)."""
    found = []      # (rank, version, exact, source, variant)
    for rel, glob_args, stages, chain in _prod_dockerfiles(repo):
        for i, (_n, raw, ins) in enumerate(stages):
            rank = (i not in chain, len(rel.parts))
            base = _resolved(raw, _lower(glob_args))
            if base is not None and (got := image_runtime(name, base)) is not None:
                found.append((rank, got[0], got[1], f"{rel.as_posix()}: FROM {base}", got[2]))
                continue
            # an image that builds the runtime itself: a version arg, or a source tarball URL
            last = [(k, v) for k, v in glob_args.items()] if i == len(stages) - 1 else []
            for k, v in _stage_args(glob_args, ins) + last:
                if k in _ARGS.get(name, ()) and (ver := _version(v))[0]:
                    found.append((rank, *ver, f"{rel.as_posix()}: {k}={v}", ""))
                elif name in _TARBALL and (m := _TARBALL[name].search(v)):
                    found.append((rank, *_version(m.group(1)), f"{rel.as_posix()}: {k}={v}", ""))
    found.sort(key=lambda x: (x[0], not x[2], not x[1]))     # rank, then an exact pin, then any version
    seen, out = set(), []
    for _rank, v, exact, src, variant in found:
        if src not in seen:
            seen.add(src)
            out.append((v, exact, src, variant))
    return out


def _read(p: Path) -> str:
    try:
        return p.read_text(errors="replace") if p.is_file() else ""
    except OSError:
        return ""


def _line(v: str) -> tuple[str, bool]:
    """A build target bounds the runtime, it doesn't pin it: the major.minor line, floating."""
    return ".".join(v.split(".")[:2]), False


def _from_files(repo: Path, name: str) -> list[tuple[str, bool, str]]:
    out = []
    tv = _read(repo / ".tool-versions")
    if name == "ruby":
        if (m := re.search(r"^RUBY VERSION\s*\n\s+ruby\s+(\S+)", _read(repo / "Gemfile.lock"), re.M)):
            out.append((*_version(m.group(1)), f"Gemfile.lock: RUBY VERSION {m.group(1)}"))
        if (s := _read(repo / ".ruby-version").strip().split("\n")[0]) and (v := _version(s, "ruby-"))[0]:
            out.append((*v, f".ruby-version: {s}"))
        if (m := re.search(r"^ruby\s+(\S+)", tv, re.M)) and (v := _version(m.group(1)))[0]:
            out.append((*v, f".tool-versions: ruby {m.group(1)}"))
        # only a literal pin: `ruby "~> 3.3.2"` / `ruby '>= 3.0'` say which versions are allowed, not which runs
        if (m := re.search(r"^ruby\s+['\"](\d+\.\d+\.\d+)['\"]", _read(repo / "Gemfile"), re.M)):
            out.append((m.group(1), True, f"Gemfile: ruby \"{m.group(1)}\""))
    elif name == "php":
        if (m := re.search(r"^php\s+(\S+)", tv, re.M)) and (v := _version(m.group(1)))[0]:
            out.append((*v, f".tool-versions: php {m.group(1)}"))
        try:
            plat = ((json.loads(_read(repo / "composer.json") or "{}").get("config") or {}).get("platform") or {}).get("php")
        except (ValueError, AttributeError):
            plat = None
        if isinstance(plat, str) and (v := _version(plat))[0]:
            out.append((*_line(v[0]), f"composer.json: config.platform.php {plat} (a resolution target, not the runtime)"))
    elif name == "java":
        if (m := re.search(r"^java\s+(\S+)", tv, re.M)) and (v := _version(m.group(1), r"[a-z]+-"))[0]:
            out.append((*v, f".tool-versions: java {m.group(1)}"))
        if (s := _read(repo / ".java-version").strip().split("\n")[0]) and (v := _version(s))[0]:
            out.append((*v, f".java-version: {s}"))
        if (m := re.search(r"^java=(\S+)", _read(repo / ".sdkmanrc"), re.M)) and (v := _version(m.group(1)))[0]:
            out.append((*v, f".sdkmanrc: java={m.group(1)}"))
        pom = _read(repo / "pom.xml")
        if (m := re.search(r"<(maven\.compiler\.release|java\.version|maven\.compiler\.target)>\s*(?:1\.)?(\d+)\s*<", pom)):
            out.append((m.group(2), False, f"pom.xml: {m.group(1)} {m.group(2)} (a build target, not the runtime)"))
        for g in ("build.gradle.kts", "build.gradle"):
            if (m := re.search(r"JavaLanguageVersion\.of\((\d+)\)|(?:source|target)Compatibility\s*=\s*['\"]?(?:JavaVersion\.VERSION_)?(?:1[._])?(\d+)",
                               _read(repo / g))):
                out.append((m.group(1) or m.group(2), False, f"{g}: Java {m.group(1) or m.group(2)} (a build target, not the runtime)"))
                break
    return out


_APPLIES = {"ruby": ("Gemfile.lock", "Gemfile"), "php": ("composer.json", "composer.lock"),
            "java": ("pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")}


def language(repo: str | Path, name: str, force: bool = False) -> Runtime | None:
    """The app's `name` runtime, or None when the repo isn't that kind of app (`force`: it is,
    whatever its files say, e.g. a JVM release artifact)."""
    repo = Path(repo)
    if not force and not any((repo / f).is_file() for f in _APPLIES[name]):
        return None
    docker, files = _from_dockerfiles(repo, name), _from_files(repo, name)
    # the production image first, even floating or versionless (ruby:alpine3.17 runs whatever
    # was latest, not the 3.1.0 a stale .ruby-version names); then an exact pin in a file
    if docker:
        v, exact, src, variant = docker[0]
        return Runtime(name, v, exact, src, [x[2] for x in docker[1:]] + [x[2] for x in files], variant)
    pick = next((x for x in files if x[1]), None) or (files[0] if files else None)
    if pick is None:
        return Runtime(name, "", False, "")
    return Runtime(name, pick[0], pick[1], pick[2], [x[2] for x in files if x is not pick])


def ruby(repo: str | Path) -> Runtime | None:
    return language(repo, "ruby")


# --- OpenSSH in an Alpine image ----------------------------------------------------

_APK_SSH = re.compile(r"\bapk\s+(?:--[\w-]+\s+|-\w+\s+)*add\b[^;&|]*?\s(openssh(?:-server)?)(?=[\s;&|]|$)")
_CHPASSWD = re.compile(r"""echo\s+(?:-e\s+)?["']?[\w.-]+:([^"'\s|]*)["']?\s*\|\s*chpasswd((?:\s+-[\w-]+)*)""")
_HASH = re.compile(r"\$[56]\$")


def _password_set(text: str) -> bool:
    """Does the image give an account a real password (a $5$/$6$ hash)? `echo "git:*" |
    chpasswd -e` (Gitea) disables one; plain `chpasswd` hashes a plaintext with SHA-512 ($6$)."""
    for m in _CHPASSWD.finditer(text):
        value, flags = m.group(1), m.group(2)
        if re.search(r"-e\b|--encrypted", flags):
            if _HASH.match(value):
                return True
        elif value not in ("", "*", "!", "!!"):
            return True
    return bool(re.search(r"\busermod\s+[^;&|]*-p\s+['\"]?\$[56]\$", text))
# an uncommented config line; in a RUN, what a sed or echo writes (not a "#PasswordAuthentication no")
_PASSAUTH_OFF_CONF = re.compile(r"^\s*PasswordAuthentication\s+no\b", re.M | re.I)
_PASSAUTH_OFF_RUN = re.compile(r"(?<![#\w])PasswordAuthentication\s+no\b", re.I)


def _alpine_branch(base: str) -> str | None:
    """'3.20' for alpine:3.20 / php:8.3-fpm-alpine3.20, '' for a floating `-alpine`, None if not Alpine."""
    image, tag = _split(base)
    if re.search(r"(?:^|/)alpine$", image.lower()):
        m = re.match(r"(\d+\.\d+)", tag or "")
        return m.group(1) if m else ""
    if (m := re.search(r"alpine(\d+\.\d+)?", tag or "")):
        return m.group(1) or ""
    return None


def openssh(repo: str | Path) -> Runtime | None:
    """sshd in an Alpine production image (musl; the openssh-server package has no PAM)."""
    repo = Path(repo)
    for rel, glob_args, stages, chain in _prod_dockerfiles(repo):
        by_name = {n: i for i, (n, _b, _ins) in enumerate(stages) if n}
        for i in sorted(chain):
            runs = [_subst(rest, _lower(glob_args)) for kw, rest in stages[i][2] if kw == "RUN"]
            hit = next((m.group(1) for r in runs if (m := _APK_SSH.search(r))), None)
            if not hit:
                continue
            j, seen = i, set()
            while stages[j][1] in by_name and by_name[stages[j][1]] < j and j not in seen:
                seen.add(j)
                j = by_name[stages[j][1]]
            base = _resolved(stages[j][1], _lower(glob_args)) or stages[j][1]
            branch = _alpine_branch(base)
            if branch is None:
                continue        # apk on a glibc base (Wolfi): not the musl bug
            run = "\n".join(r for k in chain for kw, r in stages[k][2] if kw == "RUN")
            conf = "\n".join(_read(p) for p in repo.rglob("sshd_config*") if p.is_file() and ".git" not in p.parts)
            return Runtime("openssh", branch, False, f"{rel.as_posix()}: apk add {hit} on {base}",
                           facts={"password_set": _password_set(run),
                                  "password_auth_off": bool(_PASSAUTH_OFF_RUN.search(run) or _PASSAUTH_OFF_CONF.search(conf))})
    return None


def detect(repo: str | Path, jvm: bool = False) -> list[Runtime]:
    return [r for r in (language(repo, "ruby"), language(repo, "php"), language(repo, "java", force=jvm),
                        openssh(repo)) if r is not None]


# --- advisories ------------------------------------------------------------------

@functools.cache
def _advisories() -> tuple[dict, ...]:
    return tuple(tomllib.loads(ADVISORIES.read_text())["advisory"])


def _key(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))


def _in(v: str, lo: str, hi: str | None) -> bool:
    k = _key(v)
    return _key(lo) <= k and (hi is None or k < _key(hi))


def _alpine(adv: dict, rt: Runtime) -> tuple[bool, list[str], str]:
    fixes = adv["alpine_fixed"]
    want = f" (openssh {fixes[rt.version]} or later)" if rt.version in fixes else ""
    if rt.version and rt.version not in fixes:
        if _key(rt.version) > max(_key(b) for b in fixes if b[0].isdigit()):
            return False, [], ""
        return True, sorted(fixes.values()), f"Alpine {rt.version} has no fixed openssh package: move the image to a supported branch"
    return True, sorted(fixes.values()), (f"apk resolves openssh at build time: affected unless the image was built after "
                                          f"{adv['published']}{want}" + ("" if rt.version else " (floating alpine tag)"))


def affected(adv: dict, rt: Runtime) -> tuple[bool, list[str], str]:
    """(affected, fixed versions to move to, note). A floating or unknown version is affected
    when any version it may be is: the note says what would make it not."""
    if adv["runtime"] != rt.name:
        return False, [], ""
    if "alpine_fixed" in adv:
        return _alpine(adv, rt)
    if (only := adv.get("sapi") or adv.get("vm")) and rt.variant and rt.variant not in only:
        return False, [], ""        # the production image names another SAPI or VM (php:8.3-apache for an FPM bug, OpenJ9)
    # (lo, hi, fixed?): hi is the fix, or where a line with no fix ends (`until`)
    ranges = [(r["introduced"], r.get("fixed") or r.get("until"), bool(r.get("fixed"))) for r in adv["affected"]]
    fixed = sorted({h for _lo, h, f in ranges if f}, key=_key)
    if not rt.version:
        return True, fixed, (f"{rt.name} version not pinned anywhere in the repo"
                             f"{' (' + rt.source + ')' if rt.source else ''}: affected unless it runs "
                             f"{', '.join(fixed) or 'a fixed release'} or later on its line")
    if rt.exact:
        hit = next(((lo, hi, f) for lo, hi, f in ranges if _in(rt.version, lo, hi)), None)
        if hit is None:
            return False, [], ""
        return True, fixed, "" if hit[2] else f"no fixed {'.'.join(rt.version.split('.')[:2])} release: move to {', '.join(fixed)}"
    # a floating x / x.y line: affected if any version on it is; fixed once rebuilt
    line = _key(rt.version)
    n = len(line)
    hits = [(lo, hi, f) for lo, hi, f in ranges
            if _key(lo)[:n] <= line and (hi is None or line < _key(hi)[:n] or (f and _key(hi)[:n] == line))]
    if not hits:
        return False, [], ""
    on_line = [hi for _lo, hi, f in hits if f and _key(hi)[:n] == line]
    return True, fixed, (f"floating {rt.version} ({rt.source}): affected unless it was built after "
                         f"{adv['published']} from {on_line[0]} or later" if on_line else
                         f"floating {rt.version} ({rt.source}): no fixed release on this line, move to {', '.join(fixed)}")


def default_reachable(adv: dict, prod: set[tuple[str, str]]) -> list[str]:
    """The production dependencies (OSV ecosystem, name) the advisory says reach it by default."""
    want = {(eco, n) for eco, names in (adv.get("default_reachable") or {}).items()
            if isinstance(names, list) for n in names}
    return sorted(n for _e, n in prod & want)


def records(repo: str | Path, name: str, start: int = 1, deps=(), jvm: bool = False) -> list[dict]:
    """Sweep records (osv.candidates' shape) for each runtime advisory the repo's runtimes are
    in, numbered from `start`. `deps`: the scan's osv.Dep list (the default-reachable rule reads
    the production ones). `jvm`: the scan has a JVM release artifact, so the app is Java."""
    repo = Path(repo)
    prod = {(d.ecosystem, d.name) for d in deps if not d.dev}
    out = []
    for rt in detect(repo, jvm=jvm):
        for adv in _advisories():
            hit, fixed, note = affected(adv, rt)
            if not hit:
                continue
            # the fix on the app's own line first (an 8.3 app moves to 8.3.37, not 8.2.36)
            line = rt.version.split(".")[:2] if rt.name != "openssh" else []
            fixed = sorted(fixed, key=lambda f: f.split(".")[:len(line)] != line[:len(f.split("."))] if line else False)
            rule = {}
            if (by := default_reachable(adv, prod)):
                rule = {"reachability": "reachable", "reach_source": "runtime-rule",
                        "reach_note": f"production dependencies {', '.join(by)}: {adv['default_reachable']['note']}"}
            elif rt.name == "openssh" and rt.facts.get("password_set") and not rt.facts.get("password_auth_off"):
                rule = {"reachability": "reachable", "reach_source": "runtime-rule",
                        "reach_note": "the image sets a password and leaves PasswordAuthentication on (the default)"}
            conds = []
            if rt.name == "openssh":
                conds.append("image sets a password: " + ("yes" if rt.facts.get("password_set") else "not seen"))
                conds.append("PasswordAuthentication no: " + ("set" if rt.facts.get("password_auth_off") else "not seen"))
            if adv.get("requires"):
                conds.append(adv["requires"])
            where = f"{rt.name} {rt.version or '(version unknown)'}{' ' + rt.variant if rt.variant else ''} from {rt.source or 'no pin'}"
            out.append({"kind": "keep", "pr": f"{name}#{start + len(out)}", "facts": {
                "package": rt.name, "version": rt.version, "ecosystem": "runtime", "is_go": False,
                "advisories": [adv["ids"], [rt.name]],
                "advisory_summary": (f"[{adv['name']}: the {rt.name} runtime itself; {where}"
                                     f"{'; ' + note if note else ''}{'; ' + '; '.join(conds) if conds else ''}] "
                                     f"{adv['summary']} — {adv['details']}")[:1400],
                "vuln_symbols": list(adv.get("symbols", [])), "vuln_symbols_source": "runtime-advisory",
                "fixed": fixed, "severity": adv.get("severity", ""), "direct": True, "dev": False,
                "malicious": False, "suspected_malicious": False, "malware_hints": [], "malware_check": None,
                "advisory_origin": "runtime-advisory",
                "runtime": {"source": rt.source, "exact": rt.exact, "others": rt.others, "note": note,
                            "variant": rt.variant, **rt.facts},
                **rule}})
    return out

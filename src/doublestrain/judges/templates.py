"""Library code exposed to user-authored templates (templates).

The 0.90-band test's one wrong (a py8 row, Django CVE-2026-1285) was a correlated
miss: split and opus both saw only the app's own `Truncator(value).words(n)` (html=False)
and called the HTML truncation DoS not_reachable. The route they missed is the template
language: the app renders strings users store (custom links, computed fields, export
templates) with `engines["jinja"].from_string(...)`, and that backend is
django_jinja, whose default extensions include DjangoFiltersExtension, so every Django
built-in filter (truncatechars_html, truncatewords_html, urlize, ...) is callable by
whoever can write such a template. No grep of the app finds those filter names.

`template_exposure_note` states that fact for the judges: the app renders template source
that is not a literal (the sites, so a judge can check where it comes from), and how the
row's package is reachable from inside such templates:
  - the package IS the template engine rendering it (jinja2, Liquid, Twig, Handlebars, Tera,
    Velocity, FreeMarker...): its parser and sandbox see that source;
  - Django's built-in filters, exposed by Django's own engine or by a django_jinja backend
    left on its default extensions, when the advisory names one of those filters;
  - a package imported by an app file that registers template filters/helpers/globals.
It is a fact about where template source comes from, not a verdict: rendering a non-literal
string is not proof that untrusted users author it (an admin-only feature, a fixed error
page). It is added to the usage every tier sees and salted into the judge cache key, so only
those rows are asked again.
"""
import functools
import os
import re
from pathlib import Path

from .usage import _EXTS, _app_files, _import_re, _MAX_FILE_BYTES, is_test_path

# A render of template SOURCE (not a template file by name) whose first argument does not
# start with a string literal. Per ecosystem: (engine label, its packages, regex). The regex's
# `ARG` is filled with a negative lookahead for a literal opening quote.
_LIT = r"""(?!\s*(?:[rbuRBU]?["']|<<[~-]?['"]?\w|%[qQ]?[\[{(]|\)))"""
_RENDERS = {
    "pypi": [
        ("jinja2 or django templates", ("jinja2",), r"\.from_string\(ARG"),     # engine decided per site
        ("jinja2", ("jinja2",), r"\bjinja2\.Template\(ARG"),
        ("django templates", ("django",), r"\bdjango\.template\.Template\(ARG|\bEngine\(\)\.from_string\(ARG"),
        ("mako", ("mako",), r"\bmako\.template\.Template\(ARG"),
    ],
    "rubygems": [
        ("liquid", ("liquid",), r"\bLiquid::Template\.parse\(ARG"),
        ("erb", ("erb",), r"\bERB\.new\(ARG"),
        ("mustache", ("mustache",), r"\bMustache\.render\(ARG"),
        ("handlebars", ("handlebars", "handlebars.rb"), r"\bHandlebars(?:::Context)?\.new\b.*\.compile\(ARG"),
    ],
    "composer": [
        ("twig", ("twig/twig",), r"->createTemplate\(ARG"),
        ("blade", ("laravel/framework", "illuminate/view"), r"\bBlade::render\(ARG"),
        ("mustache", ("mustache/mustache",), r"\bMustache_Engine\b.*->render\(ARG"),
        ("smarty", ("smarty/smarty",), r"->fetch\(\s*['\"](?:string|eval):"),
    ],
    "npm": [
        ("handlebars", ("handlebars",), r"\bHandlebars\.compile\(ARG"),
        ("nunjucks", ("nunjucks",), r"\bnunjucks\.renderString\(ARG|\.renderString\(ARG"),
        ("ejs", ("ejs",), r"\bejs\.render\(ARG|\bejs\.compile\(ARG"),
        ("lodash template", ("lodash", "lodash.template"), r"\b_\.template\(ARG|\blodash\.template\(ARG"),
        ("pug", ("pug",), r"\bpug\.(?:compile|render)\(ARG"),
        ("mustache", ("mustache",), r"\bMustache\.render\(ARG"),
        ("liquidjs", ("liquidjs",), r"\.parseAndRender\(ARG|\.parseAndRenderSync\(ARG"),
    ],
    "cargo": [
        ("tera", ("tera",), r"\badd_raw_template\(\s*[^,]+,ARG|\bTera::one_off\(ARG|\.render_str\(ARG"),
        ("minijinja", ("minijinja",), r"\.add_template(?:_owned)?\(\s*[^,]+,ARG|\.template_from_str\(ARG"),
        ("handlebars", ("handlebars",), r"\.register_template_string\(\s*[^,]+,ARG|\.render_template\(ARG"),
    ],
    "maven": [
        ("velocity", ("org.apache.velocity:velocity-engine-core", "org.apache.velocity:velocity"),
         r"\b(?:Velocity|[vV]elocityEngine|engine)\.evaluate\("),
        ("freemarker", ("org.freemarker:freemarker",), r"\bnew\s+Template\([^;]*new\s+StringReader\("),
    ],
}
# app files that add functions to a template language (filters, helpers, globals)
_REGISTERS = re.compile(r"\.filters\s*\[|\.filters\.update\(|@register\.(?:filter|simple_tag)\b|\.globals\s*\[|"
                        r"\.globals\.update\(|Liquid::Template\.register_filter\b|new\s+(?:\\?Twig\\)?TwigFilter\(|"
                        r"\bregisterHelper\(|\.addFilter\(|\.register_filter\(|\.register_helper\(")
# django_jinja's Jinja2 backend: DEFAULT_EXTENSIONS includes DjangoFiltersExtension unless OPTIONS sets its own
# `.from_string(` is also Version/Money/... parsing: it counts only in a file that names a template engine
_PY_ENGINE_FILE = re.compile(r"\bjinja2\b|\bengines\s*\[|\bEnvironment\(|django\.template|django_jinja")
_DJ_JINJA = re.compile(r"django_jinja\.backend\.Jinja2")
_DJ_EXT_SET = re.compile(r"""["']extensions["']\s*:""")
# Django's built-in template filters (django/template/defaultfilters.py) as the advisory gate: only the
# distinctive names (`date`, `first`, `default` are in every advisory), or the advisory saying "template filter"
_DJANGO_FILTERS = (
    "addslashes capfirst escapejs json_script floatformat iriencode linenumbers make_list slugify stringformat "
    "truncatechars truncatechars_html truncatewords truncatewords_html urlencode urlize urlizetrunc wordcount "
    "wordwrap force_escape escapeseq linebreaks linebreaksbr safeseq striptags dictsort dictsortreversed "
    "unordered_list get_digit timesince timeuntil default_if_none divisibleby yesno filesizeformat pluralize "
    "phone2numeric").split()
_DJANGO_GATE = re.compile(r"\b(?:" + "|".join(map(re.escape, _DJANGO_FILTERS)) + r")\b|template filters?\b", re.I)
_FRAMEWORKS = {"django": re.compile(r"templat|" + _DJANGO_GATE.pattern, re.I),
               "laravel-framework": re.compile(r"\bblade\b|templat", re.I),
               "illuminate-view": re.compile(r"\bblade\b|templat", re.I)}
_MAX_SITES = 8


def _norm(name: str) -> str:
    return name.lower().replace("_", "-")


@functools.lru_cache(maxsize=64)
def _scan(root_s: str, ecosystem: str):
    """(render sites [(engine, packages, site)], django filters exposed: [site], registration files
    [(rel, text)]) for the app's non-test source."""
    root = Path(root_s)
    renders = [(e, pk, re.compile(rx.replace("ARG", _LIT))) for e, pk, rx in _RENDERS.get(ecosystem, [])]
    sites, django, regs = [], [], []
    for f, rel in _app_files(root, _EXTS.get(ecosystem, ())):
        if is_test_path(rel):
            continue
        try:
            if f.stat().st_size > _MAX_FILE_BYTES:
                continue
            text = f.read_text(errors="replace")
        except OSError:
            continue
        if ecosystem == "pypi" and _DJ_JINJA.search(text):
            if not _DJ_EXT_SET.search(text) or "DjangoFiltersExtension" in text:
                n = text[: _DJ_JINJA.search(text).start()].count("\n") + 1
                django.append(f"{rel}:{n}: django_jinja Jinja2 backend with DjangoFiltersExtension "
                              "(its default extensions): Django's built-in filters are callable in its templates")
        generic_ok = ecosystem != "pypi" or bool(_PY_ENGINE_FILE.search(text))
        lines = text.splitlines()
        for i, ln in enumerate(lines, 1):
            s = ln.strip()
            if s.startswith(("#", "//", "*", "/*")):
                continue
            for e, pk, rx in renders:
                if rx.pattern.startswith(r"\.from_string") and not generic_ok:
                    continue
                if rx.search(ln):
                    if rx.pattern.startswith(r"\.from_string"):
                        # whose from_string: Django's engine, or Jinja (jinja2 itself / a django_jinja backend)
                        e, pk = (("django templates", ("django",)) if re.search(r"""engines\[\s*['"]django['"]""", ln)
                                 or "django.template" in text and "jinja" not in text.lower()
                                 else ("jinja2", ("jinja2",)))
                    sites.append((e, pk, f"{rel}:{i}: {s[:160]}"))
                    break
        if _REGISTERS.search(text):
            regs.append((str(rel), text))
    return sites, django, regs


def template_exposure_note(repo_path: str, ecosystem: str, dependency: str, advisory: str = "",
                           version: str = "", import_name: str = "") -> str:
    """A fact for rows whose package is reachable from inside templates the app renders from
    non-literal source. Empty when the app renders no such template, or the package is neither
    the engine, nor Django's filters behind an advisory naming one, nor imported by a file that
    registers template functions."""
    if ecosystem not in _RENDERS or os.environ.get("SSVC_TEMPLATE_NOTE", "1") == "0":
        return ""
    root = Path(repo_path).expanduser().resolve()
    sites, django, regs = _scan(str(root), ecosystem)
    if not sites:
        return ""
    dep = _norm(dependency)
    how = []
    eng = [s for e, pk, s in sites if dep in {_norm(p) for p in pk}]
    # a framework that only includes a template engine (Django, Laravel) counts as the engine only
    # for an advisory about its templates; its cache middleware or ORM is not reached from a template
    if eng and dep in _FRAMEWORKS and not _FRAMEWORKS[dep].search(advisory or ""):
        eng = []
    if eng:
        how.append(f"{dependency} is the template engine rendering that source: its parser/compiler and any "
                   "sandbox run on it.")
    if ecosystem == "pypi" and dep == "django" and _DJANGO_GATE.search(advisory or ""):
        own = [s for e, pk, s in sites if e == "django templates"]
        if django:
            how.append("Django's built-in template filters are exposed to those templates:")
            how += [f"      {s}" for s in django[:3]]
        elif own:
            how.append("Django's own engine renders that source, so its built-in template filters are callable "
                       "from it.")
    try:
        imp = _import_re(ecosystem, dependency, import_name, root)
    except Exception:
        imp = None
    # the template frameworks themselves are imported by every file that registers a filter: not evidence
    frameworks = {_norm(p) for e, pk, rx in _RENDERS[ecosystem] for p in pk}
    reg = [rel for rel, text in regs if imp is not None and imp.search(text)] if dep not in frameworks else []
    if reg:
        how.append(f"{dependency} is imported by app file(s) that register template filters/helpers/globals: "
                   + ", ".join(reg[:4]))
    if not how:
        return ""
    lines = ["[doublestrain note, from the app's source: the app renders template SOURCE that is not a literal, "
             "so whoever authors that source (often users or admins, via stored templates, custom links, computed "
             "fields, email/export templates) can call what the template language exposes. A grep of the app for "
             "the vulnerable function does NOT see calls made from inside those templates. Check where the "
             "source comes from and who can write it:]"]
    lines += [h if h.startswith("      ") else f"  - {h}" for h in how]
    lines.append("  render sites:")
    lines += [f"    {s}" for e, pk, s in sites[:_MAX_SITES]]
    if len(sites) > _MAX_SITES:
        lines.append(f"    ... {len(sites) - _MAX_SITES} more")
    return "\n".join(lines)

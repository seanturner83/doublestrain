"""templates.py: library code exposed to user-authored templates (a py8 miss)."""
import pytest

from doublestrain.judges.templates import _scan, template_exposure_note

TRUNC = ("`django.utils.text.Truncator.chars()` and `Truncator.words()` methods (with `html=True`) and the "
         "`truncatechars_html` and `truncatewords_html` template filters allow a remote attacker to cause a DoS")
CACHE = "cache middleware may expose private responses when unrelated request cookies are present"


@pytest.fixture(autouse=True)
def _fresh():
    _scan.cache_clear()


def _jinja_app(tmp_path, extensions=""):
    app = tmp_path / "app"
    (app / "core").mkdir(parents=True)
    (app / "core/settings.py").write_text(
        'TEMPLATES = [{"NAME": "jinja", "BACKEND": "django_jinja.backend.Jinja2",\n'
        f'  "OPTIONS": {{{extensions}"environment": "jinja2.sandbox.SandboxedEnvironment"}}}}]\n')
    (app / "core/data.py").write_text(
        "from django.template import engines\n\ndef render_jinja2(template_code, context):\n"
        '    return engines["jinja"].from_string(template_code).render(context)\n')
    (app / "core/text.py").write_text("from django.utils.text import Truncator\nTruncator(v).words(5)\n")
    return app


def test_django_filters_exposed_through_django_jinja_defaults(tmp_path):
    note = template_exposure_note(str(_jinja_app(tmp_path)), "pypi", "django", TRUNC, "4.2.17")
    assert "DjangoFiltersExtension" in note and "core/settings.py:1" in note
    assert "core/data.py:4" in note                              # the render site, for the judge to check
    assert "is the template engine" not in note                  # jinja renders it, not django's engine


def test_django_note_needs_a_filter_advisory(tmp_path):
    assert template_exposure_note(str(_jinja_app(tmp_path)), "pypi", "django", CACHE) == ""


def test_explicit_extensions_without_django_filters_are_silent(tmp_path):
    app = _jinja_app(tmp_path, extensions='"extensions": ["jinja2.ext.do"], ')
    assert template_exposure_note(str(app), "pypi", "django", TRUNC) == ""


def test_engine_package_gets_the_note(tmp_path):
    note = template_exposure_note(str(_jinja_app(tmp_path)), "pypi", "jinja2", "sandbox breakout via format")
    assert "jinja2 is the template engine" in note


def test_literal_template_source_is_not_user_authored(tmp_path):
    app = tmp_path / "app"
    app.mkdir()
    (app / "r.py").write_text('import jinja2\nenv = jinja2.Environment()\nenv.from_string("Hello {{ name }}")\n')
    assert template_exposure_note(str(app), "pypi", "jinja2", "sandbox breakout") == ""


def test_from_string_outside_template_files_does_not_count(tmp_path):
    app = tmp_path / "app"
    app.mkdir()
    (app / "v.py").write_text("from packaging.version import Version\nVersion.from_string(raw)\n")
    assert template_exposure_note(str(app), "pypi", "jinja2", "sandbox breakout") == ""


def test_package_imported_by_a_filter_registration_file(tmp_path):
    app = _jinja_app(tmp_path)
    (app / "core/filters.py").write_text("import markdown\nfrom django import template\nregister = template.Library()\n"
                                         "@register.filter\ndef render_markdown(v):\n    return markdown.markdown(v)\n")
    note = template_exposure_note(str(app), "pypi", "markdown", "ReDoS in markdown parsing")
    assert "core/filters.py" in note
    # the framework itself is imported by every registration file: not evidence
    assert template_exposure_note(str(app), "pypi", "django", CACHE) == ""


def test_liquid_in_ruby_and_twig_in_php(tmp_path):
    rb = tmp_path / "rb"
    (rb / "app").mkdir(parents=True)
    (rb / "app/mail.rb").write_text("template = Liquid::Template.parse(record.body)\n")
    assert "liquid is the template engine" in template_exposure_note(str(rb), "rubygems", "liquid", "x")
    php = tmp_path / "php"
    (php / "src").mkdir(parents=True)
    (php / "src/R.php").write_text("<?php\n$t = $this->twig->createTemplate($invoice->template);\n")
    assert "twig/twig is the template engine" in template_exposure_note(str(php), "composer", "twig/twig", "x")


def test_switched_off(tmp_path, monkeypatch):
    monkeypatch.setenv("SSVC_TEMPLATE_NOTE", "0")
    assert template_exposure_note(str(_jinja_app(tmp_path)), "pypi", "django", TRUNC) == ""


def test_bare_judge_prompt_has_no_harness_context(tmp_path):
    from doublestrain.judges import ReachQuery
    from doublestrain.judges.claude_code import ClaudeBareJudge
    j = ClaudeBareJudge(model="opus")
    q = ReachQuery(repo_path=str(_jinja_app(tmp_path)), ecosystem="pypi", dependency="django", cve="CVE-2026-1285",
                   vuln_symbols=("truncatechars_html",), advisory=TRUNC, version="4.2.17")
    p = j._prompt(q)
    assert "pre-pass" not in p and "Vulnerable symbol" not in p and "doublestrain note" not in p
    assert TRUNC in p and "4.2.17" in p
    assert j._sources(q) == ([], []) and "@prepass" not in j.fingerprint()

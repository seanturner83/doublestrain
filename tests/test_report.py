"""The shareable HTML scan report (doublestrain/report.py): groups by decision, surfaces
the judge trail + evidence, and is a single self-contained document."""
from doublestrain.report import render

PROV = {"name": "demo", "exposure": "public-internet", "judge": "cascade",
        "judge_wall_s": 3.2, "claude_spend": {"claude-opus-5-5": 0.12},
        "osv": {"deps": 120, "advisories": 3, "vulnerable_packages": 2}}

ROWS = [
    {"pr": "demo#1", "package": "nokogiri", "version": "1.15.4", "ids": ["CVE-2025-24928"],
     "dev": False, "direct": True, "fixed": ["1.16.2"], "severity": "CRITICAL", "decision": "Act",
     "reason": "reachable via untrusted XML", "malicious": False, "suspected_malicious": False,
     "reachability": "reachable", "reach_source": "claude", "reach_confidence": 0.82,
     "kev": True, "epss": 0.91, "epss_percentile": 0.995,
     "judge": {"verdict": "reachable", "confidence": 0.82, "source": "claude", "model": "claude-opus-5-5",
               "rationale": "parses attacker XML in import.rb", "evidence": ["app/services/import.rb:44"],
               "corroborates": "", "trail": [{"source": "split", "verdict": "unsure", "confidence": 0.4}]}},
    {"pr": "demo#2", "package": "rack", "version": "2.2.8", "ids": ["CVE-2025-27111"],
     "dev": False, "direct": False, "fixed": [], "severity": "LOW", "decision": "Track",
     "reason": "sendfile off in default config", "malicious": False, "suspected_malicious": False,
     "reachability": "not_reachable", "reach_source": "split", "reach_confidence": 0.95,
     "kev": False, "epss": 0.002, "epss_percentile": 0.1, "judge": None},
]


def test_report_is_one_self_contained_doc_grouped_by_decision():
    h = render(ROWS, PROV)
    assert h.startswith("<!doctype html>") and h.rstrip().endswith("</html>")
    # no external resources (self-contained)
    assert "http://" not in h and "https://" not in h and "src=" not in h
    # both tiers present with their advisories; one card each
    assert ">Act <" in h and ">Track <" in h
    assert h.count("<details") == h.count("</details>") == 2


def test_report_surfaces_judge_trail_evidence_and_the_no_judge_case():
    h = render(ROWS, PROV)
    # the accepted judge, its model, the not-accepted earlier tier, and the call site
    assert "✓ accepted" in h and "claude-opus-5-5" in h
    assert "split" in h and "not accepted" in h
    assert "app/services/import.rb:44" in h
    # the exposure-decided row says no judge ran
    assert "no code-reachability judge ran" in h
    # KEV/EPSS badges rendered
    assert "KEV" in h and "EPSS 0.910" in h


def test_report_filter_data_attributes_present():
    h = render(ROWS, PROV)
    # client-side filters key off these
    assert 'data-kev="1"' in h and 'data-direct="1"' in h and 'data-fix="1"' in h
    assert 'data-direct="0"' in h  # the transitive row


def test_report_has_ssvc_decision_funnel():
    h = render(ROWS, PROV)
    assert 'class="funnel"' in h and "SSVC decision funnel" in h
    # reachability source nodes and decision sink nodes, with counts, both present
    assert ">reachable 1<" in h or "reachable 1" in h
    assert "Act 1" in h and "Track 1" in h
    # the not_reachable row is bucketed as unreachable, not dropped
    assert "unreachable 1" in h
    # still one self-contained document, funnel included (SVG, no external refs)
    assert "<svg" in h and "http://" not in h and "https://" not in h and "src=" not in h

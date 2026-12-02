"""Render an ssvc-scan result set as a self-contained, shareable HTML report.

`render(rows, prov)` returns a single HTML document (inline CSS/JS, no external
resources) grouping advisories by SSVC decision (Act / Attend / Track) and showing,
per advisory, why it landed there: the reachability verdict and which judge/source
settled it (with confidence, model and the escalation trail), the evidence call
sites, the fix versions, and KEV/EPSS. The `rows` are exactly the `results.jsonl`
records the harness already reads, so the report and the benchmark dashboard share
one data model.
"""
from __future__ import annotations

import html
import json
from datetime import datetime

from .brand import favicon, mark

_TIERS = ("Act", "Attend", "Track")
_TIER_NOTE = {
    "Act": "Reachable or unproven on an exposed surface — patch now.",
    "Attend": "Real but bounded — schedule a fix.",
    "Track": "Not reachable in this app, or otherwise deferrable — watch for change.",
}


def _e(x) -> str:
    return html.escape(str(x), quote=True)


def _num(x):
    return None if x is None or x == "" else float(x)


def _sev(sev: str) -> str:
    s = (sev or "").upper()
    cls = {"CRITICAL": "bad", "HIGH": "bad", "MODERATE": "warn", "MEDIUM": "warn", "LOW": "muted"}.get(s, "muted")
    return f'<span class="badge {cls}">{_e(s or "—")}</span>' if s else ""


def _reach_badge(r: dict) -> str:
    v = r.get("reachability") or "unknown"
    cls = {"not_reachable": "ok", "reachable": "bad", "unsure": "warn",
           "unavailable": "muted", "unmeasured": "held"}.get(v, "muted")
    conf = _num(r.get("reach_confidence"))
    src = r.get("reach_source") or ""
    tail = f" · {_e(src)}@{conf:.2f}" if src and conf is not None else (f" · {_e(src)}" if src else "")
    return f'<span class="badge {cls}">{_e(v)}{tail}</span>'


def _epss(r: dict) -> str:
    e, p = _num(r.get("epss")), _num(r.get("epss_percentile"))
    if e is None:
        return ""
    pt = f" p{100 * p:.0f}" if p is not None else ""
    cls = "bad" if e >= 0.1 else ("warn" if e >= 0.01 else "muted")
    return f'<span class="badge {cls}" title="EPSS exploit-probability">EPSS {e:.3f}{pt}</span>'


def _flags(r: dict) -> list[tuple[str, str]]:
    out = []
    if r.get("malicious"):
        out.append(("bad", "MALWARE"))
    if r.get("suspected_malicious"):
        out.append(("bad", "SUSPECTED MALWARE"))
    if r.get("kev"):
        out.append(("bad", "KEV"))
    if r.get("origin") == "repo-advisory":
        out.append(("held", "VENDOR ADVISORY · NOT IN OSV YET"))
    if r.get("origin") == "patch-provisional":
        out.append(("held", "PROVISIONAL · FROM FIX COMMIT, NO ADVISORY"))
    if r.get("blind"):
        out.append(("held", "BLIND · NO LOCKED VERSION"))
    if r.get("dev"):
        out.append(("muted", "dev"))
    if not r.get("direct") and str(r.get("direct")) == "False":
        out.append(("muted", "transitive"))
    return out


def _trail(judge: dict) -> str:
    """The cascade trail: which tiers answered and were passed over before the accepted one."""
    rows = []
    for t in judge.get("trail") or []:
        src = t.get("source", "?")
        vd = t.get("verdict", "?")
        cf = t.get("confidence")
        cf = f"@{cf:.2f}" if isinstance(cf, (int, float)) else ""
        rows.append(f'<li><span class="mono">{_e(src)}</span> → {_e(vd)}{_e(cf)} <em>(not accepted)</em></li>')
    acc = judge.get("source", "?")
    model = f' · {_e(judge["model"])}' if judge.get("model") else ""
    cf = judge.get("confidence")
    cf = f"@{cf:.2f}" if isinstance(cf, (int, float)) else ""
    corr = f' · corroborates {_e(judge["corroborates"])}' if judge.get("corroborates") else ""
    rows.append(f'<li><b><span class="mono">{_e(acc)}</span> → {_e(judge.get("verdict","?"))}{_e(cf)}{model}{corr}</b> ✓ accepted</li>')
    return "<ul class='trail'>" + "".join(rows) + "</ul>"


def _card(r: dict) -> str:
    ids = r.get("ids") or []
    top = ids[0] if ids else "—"
    pv = f'{r.get("package")}@{r.get("version") or "?"}'
    fixed = r.get("fixed") or []
    fix = f'fix {", ".join(map(str, fixed[:3]))}' if fixed else "no fix"
    judge = r.get("judge") if isinstance(r.get("judge"), dict) else None

    flags = _flags(r)
    flag_html = "".join(f'<span class="badge {c}">{_e(t)}</span>' for c, t in flags)
    # data-* attributes power the client-side filters/search
    data = (f'data-sev="{_e((r.get("severity") or "").upper())}" '
            f'data-kev="{int(bool(r.get("kev")))}" '
            f'data-mal="{int(bool(r.get("malicious") or r.get("suspected_malicious")))}" '
            f'data-direct="{int(str(r.get("direct")) == "True")}" '
            f'data-fix="{int(bool(fixed))}" '
            f'data-text="{_e((pv + " " + " ".join(ids) + " " + (r.get("reason") or "") + " " + (r.get("repo") or "")).lower())}"')

    detail = [f'<div class="row"><span class="k">Reason</span><span>{_e(r.get("reason") or "—")}</span></div>']
    detail += _source_rows(r)
    detail.append(f'<div class="row"><span class="k">Advisories</span><span class="mono">{_e(", ".join(ids))}</span></div>')
    detail.append(f'<div class="row"><span class="k">Reachability</span><span>{_reach_badge(r)}</span></div>')
    if judge:
        if judge.get("rationale"):
            detail.append(f'<div class="row"><span class="k">Judge rationale</span><span>{_e(judge["rationale"])}</span></div>')
        ev = judge.get("evidence") or []
        if ev:
            lis = "".join(f'<li class="mono">{_e(x)}</li>' for x in ev[:20])
            detail.append(f'<div class="row"><span class="k">Evidence</span><span><ul class="ev">{lis}</ul></span></div>')
        detail.append(f'<div class="row"><span class="k">Decision path</span><span>{_trail(judge)}</span></div>')
    else:
        detail.append('<div class="row"><span class="k">Decision path</span><span class="muted">no code-reachability judge ran '
                      '(decided by exposure + EPSS/KEV)</span></div>')
    detail.append(f'<div class="row"><span class="k">Fix</span><span>{_e(fix)}</span></div>')

    where = (f'<span class="top mono">{_e(r["repo"])}:{_e(r.get("manifest_path") or "")}</span>'
             if r.get("repo") and r.get("alerts") is not None else "")
    return (f'<details class="adv" {data}>'
            f'<summary>'
            f'{where}<span class="pv mono">{_e(pv)}</span>'
            f'<span class="top mono">{_e(top)}</span>'
            f'{_sev(r.get("severity"))}{_epss(r)}{_reach_badge(r)}{flag_html}'
            f'<span class="fix muted">{_e(fix)}</span>'
            f'</summary>'
            f'<div class="body">{"".join(detail)}</div>'
            f'</details>')


def _link(url, text) -> str:
    """A link to GitHub, only when the URL is one (row data is untrusted)."""
    u = str(url or "")
    return f'<a href="{_e(u)}" rel="noopener noreferrer">{_e(text)}</a>' if u.startswith("https://github.com/") else _e(text)


def _source_rows(r: dict) -> list[str]:
    """A drain row's origin: the repo and manifest, its Dependabot alerts and pull request,
    why it is blind, and each advisory's own verdict when the row carries several."""
    if r.get("alerts") is None:
        return []
    urls = list(r.get("alert_urls") or [])
    alerts = ", ".join(_link(urls[i] if i < len(urls) else "", f"#{n}") for i, n in enumerate(r["alerts"]))
    out = [f'<div class="row"><span class="k">Where</span><span class="mono">{_e(r.get("repo"))}:{_e(r.get("manifest_path"))}'
           f' · exposure {_e(r.get("exposure") or "unknown")}</span></div>',
           f'<div class="row"><span class="k">Dependabot alerts</span><span>{alerts or "—"}</span></div>',
           f'<div class="row"><span class="k">Pull request</span><span>'
           f'{_link(r.get("pr_url"), "#" + str(r["pr_number"])) if r.get("pr_number") else "none open"}</span></div>']
    if r.get("blind"):
        out.append(f'<div class="row"><span class="k">Blind</span><span>{_e(r["blind"])}</span></div>')
    parts = r.get("advisory_verdicts") or []
    if parts:
        lis = "".join(f'<li><span class="mono">{_e(", ".join(p.get("ids") or []))}</span> (alert #{_e(p.get("alert"))}) → '
                      f'{_e(p.get("reachability"))}</li>' for p in parts)
        out.append(f'<div class="row"><span class="k">Per advisory</span><span><ul class="ev">{lis}</ul></span></div>')
    return out


def _drain_sections(prov: dict) -> str:
    """The drain's own tables: the per-repo funnel, exposure-map misses and blind alerts."""
    d = prov.get("drain")
    if not isinstance(d, dict):
        return ""
    cols = (("alerts", "alerts"), ("records", "package versions"), ("blind", "blind"), ("map_miss", "not in map"),
            ("judged", "judged"), ("reachable", "reachable"), ("not_reachable", "not reachable"), ("unresolved", "open"),
            ("prs_linked", "PRs"), ("Act", "Act"), ("Attend", "Attend"), ("Track", "Track"))
    head = "<tr><th>repo</th>" + "".join(f"<th>{_e(h)}</th>" for _k, h in cols) + "</tr>"
    body = "".join(f'<tr><td class="mono">{_e(repo)}</td>' + "".join(f"<td>{_e(f.get(k, 0))}</td>" for k, _h in cols) + "</tr>"
                   for repo, f in (d.get("funnel") or {}).items())
    out = [f'<section class="funnel"><h2>Per repo</h2><table class="tbl">{head}{body}</table></section>']
    nums = lambda ns: ", ".join(f"#{n}" for n in ns[:30]) + (" …" if len(ns) > 30 else "")  # noqa: E731
    if d.get("map_misses"):
        rows = "".join(f'<tr><td class="mono">{_e(m["key"])}</td><td>{len(m["alerts"])}</td><td>{_e(nums(m["alerts"]))}</td></tr>'
                       for m in d["map_misses"])
        out.append('<section class="funnel"><h2>Not in the exposure map</h2><p class="tiernote muted">Graded as exposure '
                   '<code>unknown</code>. Add these keys to the map.</p>'
                   f'<table class="tbl"><tr><th>key</th><th>alerts</th><th>numbers</th></tr>{rows}</table></section>')
    if d.get("blind"):
        rows = "".join(f'<tr><td class="mono">{_e(b["repo"])}:{_e(b["manifest_path"])}</td><td class="mono">{_e(b["package"])}</td>'
                       f'<td>{_e(nums(b["alerts"]))}</td><td>{_e(b["why"])}</td></tr>' for b in d["blind"])
        out.append('<section class="funnel"><h2>Blind</h2><p class="tiernote muted">No locked version could be read, so no '
                   'judge ran. These are graded on exposure and KEV/EPSS alone.</p>'
                   f'<table class="tbl"><tr><th>manifest</th><th>package</th><th>alerts</th><th>why</th></tr>{rows}</table></section>')
    return "".join(out)


_DCOL = {"Act": "var(--bad)", "Attend": "var(--warn)", "Track": "var(--ok)"}


def _ssvc_funnel(rows: list[dict], prov: dict) -> str:
    """A self-contained SVG Sankey: reachability state -> SSVC decision. Shows directly why an
    unjudged public-internet scan piles into Attend (reachability unavailable, exposure fail-safe),
    and how settled not_reachable/unreachable rows flow to Track once a judge runs."""
    from collections import Counter
    total = len(rows)
    if not total:
        return ""
    _STD = {"reachable", "unscanned", "unavailable", "unreachable"}

    def bucket(r):                                  # scan rows use "unreachable"; dashboard rows "not_reachable"
        v = r.get("reachability") or "unavailable"
        v = "unreachable" if v == "not_reachable" else v
        return v if v in _STD else "unavailable"    # never drop a row from the funnel
    scount, dcount = Counter(bucket(r) for r in rows), Counter(r.get("decision") for r in rows)
    srcs = [s for s in ("reachable", "unscanned", "unavailable", "unreachable") if scount.get(s)]
    dsts = [d for d in ("Act", "Attend", "Track") if dcount.get(d)]
    flow = Counter((bucket(r), r.get("decision")) for r in rows)
    W, DH, bw, gap, pad = 860, 230, 12, 14, 16
    x0, x1 = 210, W - 210

    def layout(nodes, counts):
        avail = DH - (len(nodes) - 1) * gap if len(nodes) > 1 else DH
        sc = avail / total
        ys, y = {}, pad
        for nd in nodes:
            h = max(3, counts[nd] * sc)
            ys[nd] = (y, h); y += h + gap
        return ys, sc

    lys, lsc = layout(srcs, scount)
    rys, rsc = layout(dsts, dcount)
    loff = {s: lys[s][0] for s in srcs}
    roff = {d: rys[d][0] for d in dsts}
    parts, xm = [], (x0 + x1) / 2
    for s in srcs:
        for d in dsts:
            c = flow.get((s, d), 0)
            if not c:
                continue
            h0, h1 = max(1.0, c * lsc), max(1.0, c * rsc)
            ya, yb = loff[s], roff[d]
            loff[s] += h0; roff[d] += h1
            parts.append(
                f'<path d="M{x0},{ya:.1f} C{xm},{ya:.1f} {xm},{yb:.1f} {x1},{yb:.1f} L{x1},{yb + h1:.1f} '
                f'C{xm},{yb + h1:.1f} {xm},{ya + h0:.1f} {x0},{ya + h0:.1f} Z" fill="{_DCOL[d]}" opacity="0.30">'
                f'<title>{_e(s)} → {d}: {c}</title></path>')
    for s in srcs:
        y, h = lys[s]
        parts.append(f'<rect x="{x0 - bw}" y="{y:.1f}" width="{bw}" height="{h:.1f}" rx="2" fill="var(--muted)"/>')
        parts.append(f'<text x="{x0 - bw - 8}" y="{y + h / 2 + 4:.1f}" text-anchor="end" fill="var(--ink)" font-size="12.5">{_e(s)} {scount[s]}</text>')
    for d in dsts:
        y, h = rys[d]
        parts.append(f'<rect x="{x1}" y="{y:.1f}" width="{bw}" height="{h:.1f}" rx="2" fill="{_DCOL[d]}"/>')
        parts.append(f'<text x="{x1 + bw + 8}" y="{y + h / 2 + 4:.1f}" text-anchor="start" fill="var(--ink)" font-size="12.5">{d} {dcount[d]}</text>')
    sig = sum(1 for r in rows if r.get("kev") or (isinstance(r.get("epss"), (int, float)) and r["epss"] >= 0.10))
    mal = sum(1 for r in rows if r.get("malicious") or r.get("suspected_malicious"))
    early = sum(1 for r in rows if r.get("origin") == "repo-advisory")
    pre = sum(1 for r in rows if r.get("origin") == "patch-provisional")
    unjudged = not any(r.get("judge") for r in rows)
    cap = (f'reachability → SSVC decision · exposure <b>{_e(prov.get("exposure", "unknown"))}</b> · '
           f'exploit signal (KEV or EPSS≥0.10) on <b>{sig}</b>/{total}' + (f' · malware <b>{mal}</b>' if mal else '')
           + (f' · <b>{early}</b> from vendor advisories not yet in OSV' if early else '')
           + (f' · <b>{pre}</b> provisional, from fix commits with no advisory' if pre else ''))
    note = ('<div class="fnote muted">No reachability judge ran: every exposed advisory is Attend by the fail-safe '
            '(absence of a reachability signal is not safety). Run <code>--judge cascade</code> to settle '
            'not_reachable rows down to Track.</div>') if unjudged else ""
    svg = f'<svg viewBox="0 0 {W} {DH + pad * 2}" width="100%" role="img" aria-label="SSVC decision funnel">{"".join(parts)}</svg>'
    return f'<section class="funnel"><div class="fcap muted">{cap}</div>{svg}{note}</section>'


def render(rows: list[dict], prov: dict) -> str:
    from .redact import redact_judge
    # second layer: rows from runs before redaction existed, or written by another tool
    rows = [{**r, "judge": redact_judge(r["judge"]) if isinstance(r.get("judge"), dict) else r.get("judge")} for r in rows]
    osv = prov.get("osv", {})
    by = {t: [r for r in rows if r.get("decision") == t] for t in _TIERS}
    spend = prov.get("claude_spend") or {}
    total_cost = sum(v for v in spend.values() if isinstance(v, (int, float)))
    name = prov.get("name", "scan")
    gen = datetime.now().strftime("%Y-%m-%d %H:%M")

    sections = []
    for t in _TIERS:
        rs = by[t]
        cards = "".join(_card(r) for r in rs) or '<p class="muted">none</p>'
        sections.append(
            f'<section class="tier t-{t.lower()}"><h2>{t} <span class="count">{len(rs)}</span></h2>'
            f'<p class="tiernote muted">{_TIER_NOTE[t]}</p>{cards}</section>')

    stat = (lambda label, val, cls="": f'<div class="stat"><div class="v {cls}">{val}</div><div class="l">{label}</div></div>')
    stats = "".join([
        stat("Act", len(by["Act"]), "bad" if by["Act"] else ""),
        stat("Attend", len(by["Attend"]), "warn" if by["Attend"] else ""),
        stat("Track", len(by["Track"]), "ok"),
        *([stat("open alerts", prov["drain"].get("alerts", "—")), stat("repos", len(prov["drain"].get("funnel") or {})),
           stat("package versions", len(rows))] if isinstance(prov.get("drain"), dict) else
          [stat("deps", osv.get("deps", "—")),
           stat("advisories", osv.get("advisories", len(rows))),
           stat("vuln packages", osv.get("vulnerable_packages", "—"))]),
    ])
    funnel = _ssvc_funnel(rows, prov)
    meta = (f'exposure <b>{_e(prov.get("exposure","unknown"))}</b> · judge <b>{_e(prov.get("judge","—"))}</b> · '
            f'{prov.get("judge_wall_s","?")}s · ${total_cost:.2f} · generated {gen}')
    down = prov.get("tiers_down")
    warn = f'<div class="alert">tiers down during scan: {_e(", ".join(down))}</div>' if down else ""

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_e(name)} — SSVC scan</title>
<link rel="icon" href="{favicon()}">
<style>
:root {{
  --bg:#f6f7f9; --panel:#fff; --ink:#1b1f24; --muted:#5d6673; --line:#e2e5ea;
  --accent:#3355cc; --ok:#1d7f4e; --warn:#b26a00; --bad:#c0362c; --held:#7a55b3;
  --mono:ui-monospace,SFMono-Regular,Menlo,monospace;
}}
:root:not([data-theme="light"]) {{}}
@media (prefers-color-scheme: dark) {{
  :root:not([data-theme="light"]) {{ --bg:#0f1216; --panel:#171b21; --ink:#e6e9ee; --muted:#9aa4b1;
    --line:#2a3039; --accent:#7f9cff; --ok:#4cc38a; --warn:#e3a33b; --bad:#f0675b; --held:#b18cf0; }}
}}
:root[data-theme="dark"] {{ --bg:#0f1216; --panel:#171b21; --ink:#e6e9ee; --muted:#9aa4b1;
    --line:#2a3039; --accent:#7f9cff; --ok:#4cc38a; --warn:#e3a33b; --bad:#f0675b; --held:#b18cf0; }}
* {{ box-sizing: border-box; }}
body {{ margin:0; background:var(--bg); color:var(--ink);
  font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif; }}
.wrap {{ max-width: 980px; margin: 0 auto; padding: 24px 16px 64px; }}
h1 {{ font-size: 20px; margin: 0 0 2px; display:flex; align-items:center; gap:10px; }}
.brand {{ display:flex; align-items:center; gap:6px; color:var(--muted); font-size:13px; font-weight:600; letter-spacing:.02em; margin-bottom:6px; }}
.meta {{ color: var(--muted); font-size: 13px; margin-bottom: 16px; }}
.stats {{ display:flex; flex-wrap:wrap; gap:10px; margin-bottom:18px; }}
.funnel {{ border:1px solid var(--line); border-radius:8px; padding:12px 14px; margin-bottom:18px; background:var(--panel); }}
.funnel .fcap {{ font-size:12.5px; margin-bottom:4px; }}
.funnel .fnote {{ font-size:12px; margin-top:4px; }}
.funnel svg {{ display:block; }} .funnel code {{ font-size:12px; }}
.funnel h2 {{ font-size:14px; margin:0 0 6px; }}
table.tbl {{ border-collapse:collapse; width:100%; font-size:12.5px; }}
table.tbl th, table.tbl td {{ text-align:left; padding:3px 8px; border-bottom:1px solid var(--line); vertical-align:top; }}
table.tbl th {{ color:var(--muted); font-weight:600; }}
a {{ color:var(--accent); }}
.stat {{ background:var(--panel); border:1px solid var(--line); border-radius:8px;
  padding:10px 14px; min-width:92px; flex:1; }}
.stat .v {{ font-size:22px; font-weight:700; }}
.stat .l {{ color:var(--muted); font-size:12px; }}
.alert {{ background:color-mix(in srgb,var(--bad) 14%,transparent); border:1px solid var(--bad);
  color:var(--bad); border-radius:8px; padding:8px 12px; margin-bottom:16px; font-size:13px; }}
.controls {{ display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-bottom:18px; }}
.controls button {{ font:inherit; color:var(--muted); background:var(--panel); border:1px solid var(--line);
  border-radius:6px; padding:5px 10px; cursor:pointer; }}
.controls button.on {{ color:var(--ink); border-color:var(--accent); }}
.controls input {{ font:inherit; color:var(--ink); background:var(--panel); border:1px solid var(--line);
  border-radius:6px; padding:5px 10px; flex:1; min-width:140px; }}
.tier {{ margin-bottom:26px; }}
.tier h2 {{ font-size:16px; margin:0 0 2px; display:flex; align-items:center; gap:8px; }}
.tier h2 .count {{ font-size:12px; color:var(--muted); border:1px solid var(--line);
  border-radius:20px; padding:0 8px; }}
.t-act h2 {{ color:var(--bad); }} .t-attend h2 {{ color:var(--warn); }} .t-track h2 {{ color:var(--ok); }}
.tiernote {{ margin:0 0 10px; font-size:12px; }}
details.adv {{ background:var(--panel); border:1px solid var(--line); border-radius:8px; margin-bottom:8px; }}
details.adv[open] {{ border-color:var(--accent); }}
summary {{ list-style:none; cursor:pointer; padding:10px 12px; display:flex; flex-wrap:wrap;
  align-items:center; gap:8px; }}
summary::-webkit-details-marker {{ display:none; }}
summary::before {{ content:"▸"; color:var(--muted); }}
details[open] summary::before {{ content:"▾"; }}
.pv {{ font-weight:600; }}
.top {{ color:var(--muted); font-size:12px; }}
.fix {{ margin-left:auto; font-size:12px; }}
.badge {{ font-size:11px; border-radius:4px; padding:1px 6px; border:1px solid currentColor; white-space:nowrap; }}
.badge.ok {{ color:var(--ok); }} .badge.bad {{ color:var(--bad); }} .badge.warn {{ color:var(--warn); }}
.badge.held {{ color:var(--held); }} .badge.muted {{ color:var(--muted); }}
.body {{ padding:4px 14px 14px; border-top:1px solid var(--line); }}
.row {{ display:flex; gap:12px; padding:5px 0; align-items:flex-start; }}
.row .k {{ color:var(--muted); font-size:12px; min-width:110px; flex-shrink:0; }}
.mono {{ font-family:var(--mono); font-size:12px; }}
.muted {{ color:var(--muted); }}
ul.ev, ul.trail {{ margin:0; padding-left:16px; }}
ul.trail {{ list-style:none; padding-left:0; }}
ul.trail li {{ padding:1px 0; }}
.foot {{ color:var(--muted); font-size:12px; margin-top:28px; border-top:1px solid var(--line); padding-top:12px; }}
</style></head>
<body><div class="wrap">
<div class="brand">{mark(22, 'hdr')}doublestrain</div>
<h1>{_e(name)} — dependency risk</h1>
<div class="meta">{meta}</div>
{warn}
<div class="stats">{stats}</div>
{funnel}
{_drain_sections(prov)}
<div class="controls">
  <button data-f="all" class="on">All</button>
  <button data-f="kev">KEV</button>
  <button data-f="mal">Malware</button>
  <button data-f="direct">Direct only</button>
  <button data-f="fix">Has fix</button>
  <input id="q" type="search" placeholder="filter by package, CVE, reason…">
</div>
{"".join(sections)}
<div class="foot">SSVC triage (doublestrain). Act = patch now · Attend = schedule · Track = watch.
Decision path shows every judge tier that answered; ✓ is the one the floors accepted.</div>
</div>
<script>
const advs = [...document.querySelectorAll('details.adv')];
let active = 'all';
function apply() {{
  const q = document.getElementById('q').value.trim().toLowerCase();
  for (const a of advs) {{
    let show = active === 'all'
      || (active === 'kev' && a.dataset.kev === '1')
      || (active === 'mal' && a.dataset.mal === '1')
      || (active === 'direct' && a.dataset.direct === '1')
      || (active === 'fix' && a.dataset.fix === '1');
    if (show && q) show = a.dataset.text.includes(q);
    a.style.display = show ? '' : 'none';
  }}
  for (const s of document.querySelectorAll('.tier')) {{
    const any = [...s.querySelectorAll('details.adv')].some(a => a.style.display !== 'none');
    s.style.display = any ? '' : 'none';
  }}
}}
for (const b of document.querySelectorAll('.controls button')) {{
  b.onclick = () => {{ active = b.dataset.f;
    document.querySelectorAll('.controls button').forEach(x => x.classList.toggle('on', x === b));
    apply(); }};
}}
document.getElementById('q').addEventListener('input', apply);
</script>
</body></html>
"""

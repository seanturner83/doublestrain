"""The doublestrain mark: two strands (two independent reads) twisting tighter until they meet in one decision.

Inline it with mark(); the dot takes currentColor so it follows the page's ink in light and dark themes.
Masks cut each strand where the other passes over it, so the weave holds on any background.
"""
from __future__ import annotations

import base64

ORANGE, BLUE = "#E8833A", "#2F5FD0"
_O = "M7.0 15.0 L8.0 15.4 L9.0 16.3 L10.0 17.6 L11.0 19.2 L12.0 21.1 L13.0 23.3 L14.0 25.6 L15.0 28.0 L16.0 30.5 L17.0 33.0 L18.0 35.3 L19.0 37.5 L20.0 39.5 L21.0 41.2 L22.0 42.7 L23.0 43.8 L24.0 44.5 L25.0 44.9 L26.0 45.0 L27.0 44.6 L28.0 44.0 L29.0 43.1 L30.0 41.8 L31.0 40.4 L32.0 38.8 L33.0 37.1 L34.0 35.3 L35.0 33.4 L36.0 31.6 L37.0 29.9 L38.0 28.3 L39.0 26.9 L40.0 25.7 L41.0 24.7 L42.0 23.9 L43.0 23.4 L44.0 23.1 L45.0 23.1 L46.0 23.9 L47.0 25.2 L48.0 26.5 L49.0 27.8 L50.0 29.0 L51.0 30.1 L52.0 30.9 L53.0 31.5 L54.0 31.9 L55.0 32.0"
_B = "M7.0 49.0 L8.0 48.6 L9.0 47.7 L10.0 46.4 L11.0 44.8 L12.0 42.9 L13.0 40.7 L14.0 38.4 L15.0 36.0 L16.0 33.5 L17.0 31.0 L18.0 28.7 L19.0 26.5 L20.0 24.5 L21.0 22.8 L22.0 21.3 L23.0 20.2 L24.0 19.5 L25.0 19.1 L26.0 19.0 L27.0 19.4 L28.0 20.0 L29.0 20.9 L30.0 22.2 L31.0 23.6 L32.0 25.2 L33.0 26.9 L34.0 28.7 L35.0 30.6 L36.0 32.4 L37.0 34.1 L38.0 35.7 L39.0 37.1 L40.0 38.3 L41.0 39.3 L42.0 40.1 L43.0 40.6 L44.0 40.9 L45.0 40.9 L46.0 40.1 L47.0 38.8 L48.0 37.5 L49.0 36.2 L50.0 35.0 L51.0 33.9 L52.0 33.1 L53.0 32.5 L54.0 32.1 L55.0 32.0"


def mark(size: int = 28, uid: str = "ds", dot: str = "currentColor", ring: str = "", standalone: bool = False) -> str:
    """SVG for the mark; uid keeps mask ids unique on a page. Inline (the default) omits xmlns, which HTML
    doesn't need and the reports' no-external-URL check would trip on; standalone files and data: URIs need it."""
    ns = ' xmlns="http://www.w3.org/2000/svg"' if standalone else ""
    ring_attr = f' stroke="{ring}" stroke-width="1.5"' if ring else ""
    return (
        f'<svg{ns} viewBox="0 0 64 64" width="{size}" height="{size}" '
        f'role="img" aria-label="doublestrain"><defs>'
        f'<clipPath id="{uid}c1"><rect x="10.6" width="12" height="64"/></clipPath>'
        f'<clipPath id="{uid}c2"><rect x="29.8" width="12" height="64"/></clipPath>'
        f'<mask id="{uid}mo" maskUnits="userSpaceOnUse" x="0" y="0" width="64" height="64">'
        f'<rect width="64" height="64" fill="#fff"/>'
        f'<path d="{_B}" stroke="#000" stroke-width="12" fill="none" clip-path="url(#{uid}c1)"/></mask>'
        f'<mask id="{uid}mb" maskUnits="userSpaceOnUse" x="0" y="0" width="64" height="64">'
        f'<rect width="64" height="64" fill="#fff"/>'
        f'<path d="{_O}" stroke="#000" stroke-width="12" fill="none" clip-path="url(#{uid}c2)"/></mask></defs>'
        f'<path d="{_O}" fill="none" stroke="{ORANGE}" stroke-width="6" stroke-linecap="round" '
        f'stroke-linejoin="round" mask="url(#{uid}mo)"/>'
        f'<path d="{_B}" fill="none" stroke="{BLUE}" stroke-width="6" stroke-linecap="round" '
        f'stroke-linejoin="round" mask="url(#{uid}mb)"/>'
        f'<circle cx="57" cy="32" r="5" fill="{dot}"{ring_attr}/></svg>'
    )


def favicon() -> str:
    """data: URI for <link rel=icon>; the ringed dark dot reads on light and dark tab strips."""
    svg = mark(64, "fv", dot="#121826", ring="#F5F6F2", standalone=True)
    return "data:image/svg+xml;base64," + base64.b64encode(svg.encode()).decode()

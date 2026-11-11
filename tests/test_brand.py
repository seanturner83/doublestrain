import base64

from doublestrain.brand import favicon, mark


def test_inline_mark_is_self_contained_and_ids_are_scoped():
    a, b = mark(uid="a"), mark(uid="b")
    assert "http" not in a and a.startswith("<svg ") and a.endswith("</svg>")
    assert 'id="amo"' in a and 'id="bmo"' in b and 'id="amo"' not in b


def test_favicon_is_a_standalone_svg_data_uri():
    head, _, body = favicon().partition(",")
    assert head == "data:image/svg+xml;base64"
    svg = base64.b64decode(body).decode()
    assert 'xmlns="http://www.w3.org/2000/svg"' in svg and "#121826" in svg

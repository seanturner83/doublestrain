"""Strict readers for the two text syntaxes of pnpm and yarn lockfiles (used by `npmlock`).

`loads_all(text)` reads the YAML subset that pnpm-lock.yaml and yarn Berry's yarn.lock
are written in. Both are machine-generated, so only what their writers emit is accepted:

- block mappings nested by indentation (spaces only), `key: value` and `key:` + block;
- keys and values plain (`next@16.4.4(react@19.0.0)`, `^18.2.0 || ^19.0.0`), 'single'
  (`''` is a quote) or "double" quoted (JSON escapes);
- flow mappings and lists: `{integrity: sha512-...}`, `[x64]`, nested, with an optional
  trailing comma, on one line or (as prettier reformats them) over several;
- block lists of scalars (`- x`, indented under their key);
- literal block scalars as a mapping value (`deprecated: |-` and its indented lines, as pnpm
  writes a multi-line deprecation message): `|`, `|-`, `|+`, with an optional indentation digit;
- full-line `#` comments and `---` between documents (pnpm 10 can write two).

Plain scalars stay strings (`version: 8` is "8", so `1.10` stays a version), except
true / false / null / ~. Anything else (anchors, aliases, tags, folded `>` scalars, a block
scalar as a list item, multi-line plain or commented values, tabs, a list item that is a mapping, odd indentation) raises
ValueError naming the line, rather than being guessed at.

`yarn_v1(text)` reads classic yarn's own format:

    "@babel/code-frame@^7.0.0", "@babel/code-frame@^7.10.4":
      version "7.12.13"
      resolved "https://registry.yarnpkg.com/@babel/code-frame/-/code-frame-7.12.13.tgz#dcfc..."
      integrity sha512-HV1C...
      dependencies:
        "@babel/highlight" "^7.12.13"

into [(descriptors, {field: value | {name: range}})], one item per entry.
"""
from __future__ import annotations

import json
import re

_RESERVED = "&*!|>%@`?"          # a plain scalar may not start with these (YAML indicators)
# Lockfiles come from repositories we don't control: nesting beyond any real pnpm/yarn lock
# (a handful of levels) is rejected as a ValueError instead of recursing until RecursionError.
MAX_DEPTH = 64


def _err(n: int, why: str) -> ValueError:
    return ValueError(f"line {n}: {why}")


# --- quoted scalars -------------------------------------------------------------------

def _quoted(s: str, i: int, n: int) -> tuple[str, int]:
    """The quoted scalar starting at s[i]; returns (value, index after the closing quote)."""
    q = s[i]
    j = i + 1
    if q == "'":
        out = []
        while j < len(s):
            if s[j] == "'":
                if s[j + 1:j + 2] == "'":
                    out.append("'")
                    j += 2
                    continue
                return "".join(out), j + 1
            out.append(s[j])
            j += 1
        raise _err(n, "unterminated single-quoted string")
    while j < len(s):
        if s[j] == "\\":
            j += 2
            continue
        if s[j] == '"':
            try:
                return json.loads(s[i:j + 1]), j + 1
            except ValueError:
                raise _err(n, f"bad double-quoted string {s[i:j + 1]!r}") from None
        j += 1
    raise _err(n, "unterminated double-quoted string")


def _plain(text: str, n: int):
    text = text.strip()
    if (not text or text[0] in _RESERVED or " #" in text or ": " in text or text.endswith(":")
            or text.startswith(("- ", "{", "["))):
        raise _err(n, f"unsupported value {text!r}")
    return {"true": True, "false": False, "null": None, "~": None}.get(text, text)


# --- flow collections -------------------------------------------------------------------

def _ws(s: str, i: int) -> int:
    while i < len(s) and s[i] == " ":
        i += 1
    return i


def _flow(s: str, i: int, n: int, key: bool = False, depth: int = 0):
    """One flow value at s[i] ({...}, [...], quoted or plain); returns (value, next index).
    A plain key ends at `: `; a plain value ends at `,`, `}` or `]`."""
    if depth > MAX_DEPTH:
        raise _err(n, f"flow collections nested deeper than {MAX_DEPTH}")
    i = _ws(s, i)
    if i >= len(s):
        raise _err(n, "flow collection ends early")
    c = s[i]
    if c in "{[" and not key:
        close, out = ("}", {}) if c == "{" else ("]", [])
        i = _ws(s, i + 1)
        if s[i:i + 1] == close:
            return out, i + 1
        while True:
            if c == "{":
                k, i = _flow(s, i, n, key=True, depth=depth + 1)
                if s[i:i + 1] != ":":
                    raise _err(n, f"expected ':' in flow mapping at column {i + 1}")
                v, i = _flow(s, i + 1, n, depth=depth + 1)
                if k in out:
                    raise _err(n, f"duplicate key {k!r}")
                out[k] = v
            else:
                v, i = _flow(s, i, n, depth=depth + 1)
                out.append(v)
            i = _ws(s, i)
            if s[i:i + 1] == ",":
                i = _ws(s, i + 1)
                if s[i:i + 1] == close:                # a trailing comma (prettier writes them)
                    return out, i + 1
                continue
            if s[i:i + 1] == close:
                return out, i + 1
            raise _err(n, f"expected ',' or {close!r} at column {i + 1}")
    if c in "'\"":
        v, i = _quoted(s, i, n)
        return v, _ws(s, i)
    j = i
    while j < len(s) and s[j] not in ",{}[]" and not (key and s[j] == ":" and s[j + 1:j + 2] in (" ", "")):
        j += 1
    return _plain(s[i:j], n), j


def _depth(s: str) -> int:
    """How many `{` / `[` are still open at the end of `s` (quoted text skipped)."""
    depth, i = 0, 0
    while i < len(s):
        c = s[i]
        if c in "'\"":
            j = i + 1
            while j < len(s) and s[j] != c:
                j += 2 if c == '"' and s[j] == "\\" else 1
            i = j
        elif c in "{[":
            depth += 1
        elif c in "}]":
            depth -= 1
        i += 1
    return depth


def _value(rest: str, n: int):
    """The value after `key: ` or `- `: the whole rest of the line."""
    if rest[0] in "{[":
        v, i = _flow(rest, 0, n)
    elif rest[0] in "'\"":
        v, i = _quoted(rest, 0, n)
    else:
        return _plain(rest, n)
    if rest[i:].strip():
        raise _err(n, f"unexpected text after value: {rest[i:]!r}")
    return v


# --- block structure ----------------------------------------------------------------------

def _key(s: str, n: int) -> tuple[str, str]:
    """`key: rest` / `key:` -> (key, rest)."""
    if s[0] in "'\"":
        k, i = _quoted(s, 0, n)
    else:
        if s[0] in _RESERVED or s[0] in "{[,#":
            raise _err(n, f"unsupported key {s!r}")
        i = s.find(": ")
        if i < 0:
            if not s.endswith(":"):
                raise _err(n, f"expected 'key: value', got {s!r}")
            i = len(s) - 1
        k = s[:i]
    if s[i:i + 1] != ":" or s[i + 1:i + 2] not in (" ", ""):
        raise _err(n, f"expected ':' after key in {s!r}")
    return k, s[i + 1:].strip()


def _block(lines: list, i: int, indent: int, depth: int = 0):
    if depth > MAX_DEPTH:
        raise _err(lines[i][0], f"mappings nested deeper than {MAX_DEPTH}")
    if lines[i][2] == "-" or lines[i][2].startswith("- "):
        out_l = []
        while i < len(lines) and lines[i][1] == indent:
            n, _, s = lines[i]
            if not s.startswith("- "):
                raise _err(n, f"expected a list item, got {s!r}")
            item = s[2:].strip()
            if item[:1] not in ("'", '"', "{", "[") and (": " in item or item.endswith(":")):
                raise _err(n, "a list item that is a mapping is not supported")
            out_l.append(_value(item, n))
            i += 1
        if i < len(lines) and lines[i][1] > indent:
            raise _err(lines[i][0], "unexpected indentation")
        return out_l, i
    out: dict = {}
    while i < len(lines):
        n, ind, s = lines[i]
        if ind < indent:
            break
        if ind > indent:
            raise _err(n, "unexpected indentation")
        if s == "-" or s.startswith("- "):
            raise _err(n, "a list item in a mapping")
        k, rest = _key(s, n)
        if k in out:
            raise _err(n, f"duplicate key {k!r}")
        i += 1
        if not rest and i < len(lines) and lines[i][1] > indent and lines[i][2][0] in "{[":
            rest = lines[i][2]                         # a flow collection on the next lines,
            i += 1                                     # as prettier formats pnpm-lock.yaml
        if rest[:1] in ("{", "["):
            # quoted scalars never span lines in this subset, so the open count can be kept
            # line by line: linear, where re-scanning the joined text was quadratic
            open_, parts = _depth(rest), [rest]
            while open_ > 0:
                if i >= len(lines) or lines[i][1] <= indent:
                    raise _err(n, "unterminated flow collection")
                parts.append(lines[i][2])
                open_ += _depth(lines[i][2])
                i += 1
            rest = " ".join(parts)
        if rest:
            out[k] = _value(rest, n)
        elif i < len(lines) and lines[i][1] > indent:
            out[k], i = _block(lines, i, lines[i][1], depth + 1)
        else:
            out[k] = None
    return out, i


def _document(lines: list):
    if not lines:
        return None
    if lines[0][1] != 0:
        raise _err(lines[0][0], "a document must start at column 1")
    v, i = _block(lines, 0, 0)
    if i != len(lines):
        raise _err(lines[i][0], "unexpected indentation")
    return v


# `key: |`, `key: |-`, `key: |+2`, `key: |2-`: a literal block scalar's header (the key is
# checked by `_block` when the line is read back as `key: "..."`)
_LITERAL = re.compile(r"(?P<key>.*?): +\|(?:(?P<i1>[1-9])?(?P<c1>[-+])?|(?P<c2>[-+])(?P<i2>[1-9]))$")


def _literal(raws: list, j: int, n: int, ind: int, m) -> tuple[str, int]:
    """The literal block scalar whose header (line n, key at column `ind`) matched `m`, its
    content from raws[j]; returns (value, index of the first line after it). Content is
    verbatim: blank lines, `#` and trailing spaces in it are text."""
    digit, chomp = m["i1"] or m["i2"], m["c1"] or m["c2"] or ""
    width = ind + int(digit) if digit else None
    body, k = [], j
    while k < len(raws):
        raw = raws[k]
        lead = len(raw) - len(raw.lstrip(" "))
        if not raw.strip(" "):                         # empty, or spaces past the indent (text)
            body.append(raw[width:] if width is not None else raw)
            k += 1
            continue
        if width is None:
            if lead <= ind:
                break                                  # no content: an empty scalar
            width = lead
            if any(len(b) > width for b in body):
                raise _err(n + 1, "a block scalar's leading blank line is indented past its text")
            body = [""] * len(body)
        if lead < width:
            if lead > ind:
                raise _err(k + 1, "a block scalar's line is indented less than its first")
            break
        body.append(raw[width:])
        k += 1
    if width is None:
        body = [""] * len(body)
    trailing = 0
    while body and body[-1] == "":
        body.pop()
        trailing += 1
    if not body:
        return ("\n" * trailing if chomp == "+" else ""), k
    text = "\n".join(body)
    if chomp == "+":
        text += "\n" * (1 + trailing)
    elif chomp == "":
        text += "\n"
    return text, k


def loads_all(text: str) -> list:
    """Every document in `text` (see the module doc for the subset)."""
    docs, lines = [], []
    raws = text.splitlines()
    j = 0
    while j < len(raws):
        n, raw = j + 1, raws[j]
        j += 1
        s = raw.rstrip()
        body = s.lstrip(" ")
        if not body or body.startswith("#"):
            continue
        if body.startswith("\t"):
            raise _err(n, "tab indentation")
        if s == "---":
            docs.append(_document(lines))
            lines = []
            continue
        if s in ("...", "%YAML") or s.startswith("%"):
            raise _err(n, f"unsupported directive {s!r}")
        ind = len(s) - len(body)
        m = _LITERAL.match(body)
        if m and not body.startswith("- "):
            value, j = _literal(raws, j, n, ind, m)
            body = m["key"] + ": " + json.dumps(value)   # read back as an ordinary quoted value
        lines.append((n, ind, body))
    docs.append(_document(lines))
    return [d for d in docs if d is not None]


# --- yarn v1 ------------------------------------------------------------------------------

def _v1_token(s: str, i: int, n: int, stop: str) -> tuple[str, int]:
    """A quoted token, or a plain one running up to a character in `stop` (or the end)."""
    if s[i:i + 1] == '"':
        return _quoted(s, i, n)
    j = i
    while j < len(s) and s[j] not in stop:
        j += 1
    if j == i:
        raise _err(n, f"expected a value at column {i + 1}")
    return s[i:j], j


def _v1_header(s: str, n: int) -> list[str]:
    """`"a@^1", a@~1.2:` -> ['a@^1', 'a@~1.2']."""
    if not s.endswith(":"):
        raise _err(n, f"expected an entry header ending in ':', got {s!r}")
    s, descs, i = s[:-1], [], 0
    while True:
        d, i = _v1_token(s, i, n, ",")
        descs.append(d)
        if i == len(s):
            return descs
        if s[i:i + 2] != ", ":
            raise _err(n, f"expected ', ' between descriptors at column {i + 1}")
        i += 2


def _v1_field(s: str, n: int) -> tuple[str, str | None]:
    """`key value` -> (key, value); `key:` -> (key, None) (a block follows)."""
    k, i = _v1_token(s, 0, n, " :")
    if s[i:] == ":":
        return k, None
    if s[i:i + 1] != " ":
        raise _err(n, f"expected 'key value', got {s!r}")
    v, j = _v1_token(s, i + 1, n, " ")
    if j != len(s):
        raise _err(n, f"unexpected text after value: {s[j:]!r}")
    return k, v


def yarn_v1(text: str) -> list[tuple[list[str], dict]]:
    """The entries of a classic (v1) yarn.lock (see the module doc)."""
    entries: list[tuple[list[str], dict]] = []
    entry: dict | None = None
    block: dict | None = None
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.rstrip()
        body = s.lstrip(" ")
        if not body or body.startswith("#"):
            continue
        ind = len(s) - len(body)
        if body.startswith("\t"):
            raise _err(n, "tab indentation")
        if ind == 0:
            entry, block = {}, None
            entries.append((_v1_header(body, n), entry))
        elif ind == 2 and entry is not None:
            k, v = _v1_field(body, n)
            if k in entry:
                raise _err(n, f"duplicate field {k!r}")
            if v is None:
                block = entry[k] = {}
            else:
                entry[k], block = v, None
        elif ind == 4 and block is not None:
            k, v = _v1_field(body, n)
            if v is None or k in block:
                raise _err(n, f"unexpected {body!r}")
            block[k] = v
        else:
            raise _err(n, "unexpected indentation")
    return entries

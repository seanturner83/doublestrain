# Design: how a reachability fact is accepted

How judges' verdicts become facts the SSVC tree may use, and the guards that hold a `not_reachable` back. See the [README](../README.md) for the overview.

## Malware bypasses the reachability gate

A malicious package version is not a vulnerability that code reaches. It runs at install time on every machine that installs it: dev machines, CI and production. An advisory counts as malware when any of these holds:
- an OSV `MAL-*` record (OpenSSF malicious packages) is among its IDs;
- it carries malicious-packages origin metadata;
- it is tagged CWE-506.

Such an advisory skips the judges and grades **Act**, whatever its exposure, EPSS or reachability. The scan digest flags it `MALWARE`.

**Suspected malware** covers advisories with none of those markers, typically a compromised release of a legitimate package filed as an ordinary advisory. Missing one is the expensive error: app code usually never imports a malicious package, so a reachability judge would rightly say not reachable, and the advisory could end up on Track.

`judges/malware.py` asks Jev one bounded question about **every** unmarked advisory: is it about a malicious or compromised package version, or about a vulnerability exploited with malicious *input*? Answers are cached by advisory text, so the steady state is one call per new advisory.

The narrow text pre-filter (phrases like "malicious code", "backdoor", "compromised version", "protestware", plus CWE-912) is not a gate. It only sets how much evidence Jev must give:

| Pre-filter | Suspected when |
|---|---|
| matches | unless Jev confidently says "vulnerability" (≥ `SSVC_MALWARE_CLEAR_FLOOR`, default 0.8) |
| no match | only if Jev confidently says "malicious package" (≥ `SSVC_MALWARE_FLAG_FLOOR`, default 0.8) |
| matches, Jev unreachable, the run uses Claude | unless `claude -p` confidently says "vulnerability" (same floor) |
| Jev unreachable otherwise | if and only if the pre-filter matches |

Without Jev the pre-filter used to decide alone, and it is a poor judge: phrases like "malicious package",
"account takeover" and "malicious code" are common in ordinary advisories. So when Jev gives no answer and the
pre-filter matches, the same question goes to `claude -p` (Sonnet, `SSVC_MALWARE_MODEL`; the advisory text only, in an
empty directory, cached by text), and only its confident "vulnerability" clears the flag. `scan` and `drain` turn this
on only when the judge spec already calls Claude (`SSVC_MALWARE_FALLBACK=claude` forces it, any other value turns it
off), and never with `--offline`. An advisory with no pre-filter match is still not asked about when Jev is
unreachable: that gap is Jev's to cover. The pre-filter also no longer counts "malicious package" when the next
words make it the attacker's source or say it is harmless alone ("a malicious package index", "malicious packages
alone are not able to"); every other phrase still counts.

Suspected advisories skip the judges. They are graded on their other axes and **never fall below Attend**, flagged `SUSPECTED-MALWARE`.

Measured 2026-10-10:
- **Noise:** over 193 real unmarked OSV advisories, Jev called 192 confidently "vulnerability"; the other was below the flag floor. 0 suspected.
- **Catching:** 8 real incidents (ua-parser-js, event-stream, flatmap-stream, coa, rc, node-ipc, colors, eslint-scope) were reworded so that no pre-filter phrase matches. Jev flagged all 8 at 1.00. The earlier design, which only asked Jev about pre-filter matches, would have missed all 8.

Measured 2026-12-04, the Claude clear-check, over the 4,244 advisories in a working OSV cache: the pre-filter matched
92. Eight are compromised releases (the September 2025 npm account takeover's `debug`, `color-convert`, `color-name`,
`error-ex` and `is-arrayish`, the malicious `nx` versions, the `@mistralai` dropper, and one `MAL-` record); the other
84 are ordinary vulnerabilities, so without Jev 84 rows were flagged for nothing. Sonnet cleared all 84 and kept all 8,
at about 1c an advisory. Jev had answers for 66 of the 84 and cleared 63. The eight say "malware" in their titles, so
this measures the clearing, not how well a disguised compromise is caught.

## Acceptance is asymmetric

A wrong `not_reachable` hides a live risk, whereas a wrong `reachable` only costs triage
time. So each judge has two floors, `(reachable, not_reachable)`. They live in
`src/doublestrain/judges/floors.toml`: defaults per role, then an entry per model, keyed on
the model that actually answered (an endpoint's model id, split's matcher model, shape's
resolved claude model). Each entry records what it was measured on. A model with no entry
gets its role's defaults. Swapping the model behind an endpoint therefore doesn't
inherit another model's numbers.

| Role | Default floors (reachable, not_reachable) | Model entries |
|---|---|---|
| `jev` | (never, 0.9) | |
| `endpoint` (`local`, `workstation`, ...) | (never, 0.9), needs corroboration | qwen/qwen3.8-27b: (never, 0.9), needs corroboration |
| `jelly` | (never, 0.9), needs corroboration (an endpoint model counts) | |
| `split` | (never, 0.95) | qwen/qwen3.8-27b matcher: (never, 0.95) |
| `split:claude` (split with `claude -p` as the matcher) | split's floors, and needs corroboration in every ecosystem | claude-sonnet-5-5 matcher: (never, 0.90) on cargo and maven, 0.95 elsewhere; claude-opus-5-5 matcher: (never, 0.95); both still need corroboration |
| `shape` | (never, 0.9) | claude-opus-5-5: (never, 0.85); claude-sonnet-5-5: (never, 0.9) |
| `claude` | (0.5, 0.7) | |

`split:claude` is the same role with a different kind of matcher: `claude -p` in the app's
checkout instead of an endpoint model. Split's floors, and the ecosystems where it settles
alone (npm, Go), were measured with a Qwen matcher and say nothing about a Claude one. So a
Claude-matched `not_reachable` starts on split's floors with a second read required
everywhere, in a cascade or outside one, until that matcher model (the id that answered:
claude-sonnet-5-5 or claude-opus-5-5) has its own entry. An entry is added only for a model
that was zero-wrong at its floor on held-out sets. The second read stays `claudebare` on
Opus. With an Opus matcher both reads come from one model, and two reads by one model count
as two only if their errors are independent.

Both matcher models were measured on five sets (two Python, two Rust, one Java; 2,367
labelled rows, 1,970 of them not reachable) as the pair with `claudebare`, against the
Qwen-matcher pair on the same rows:

| Matcher | Pair at the floor, right / wrong | Coverage | Match cost per row |
|---|---|---|---|
| qwen/qwen3.8-27b | 1,150 / 1 | 0.584 | 4.4c |
| claude-sonnet-5-5 | 300 / 0 | 0.152 | 9.2c |
| claude-opus-5-5 | 264 / 0 | 0.134 | 18.8c |

Both are zero-wrong, so both have an entry, still as a pair. The Claude matchers settle far
fewer rows at 0.95 because they report 0.95 far less often than Qwen does, not because they
are wrong more often. On those rows the Sonnet pair was 983 / 0 at 0.90 (coverage 0.499) and
the Opus pair 1,369 / 0 at 0.85 (0.695), but a floor read off the rows it is judged on proves
little. So those two floors were fixed and then run on four sets no Claude matcher had seen
(two Python, one Java, one Rust; 1,666 labelled rows, 1,443 of them not reachable):

| Matcher | Floor fixed beforehand | Pair on the fresh sets, right / wrong | Coverage | Match cost per row |
|---|---|---|---|---|
| claude-sonnet-5-5 | 0.90 | 623 / 0 | 0.432 | 12.8c |
| claude-opus-5-5 | 0.85 | 928 / 1 | 0.643 | 26.5c |

Sonnet's 0.90 held on that run, so its entry was 0.90 on pypi, cargo and maven and split's 0.95
everywhere else. A later no-cache repeat of 336 of the rows produced one wrong pair call on cargo
(matcher 0.93, second read moving from 0.6 to its 0.7 floor, on a row reachable through an opt-in
setting), so cargo is back at 0.95.

Two further no-cache passes then covered every row labelled reachable in the nine sets (620: 387
pypi, 142 cargo, 91 maven), the only rows a wrong call can come from:

| Run | Matcher `not_reachable` >= 0.90 | >= 0.95 | Second read `not_reachable` >= 0.7 | Pair wrong at 0.90 | at 0.95 |
|---|---|---|---|---|---|
| Original | 6 | 0 | 17 | 0 | 0 |
| Pass 1 | 7 | 0 | 13 | 1 | 0 |
| Pass 2 | 3 | 0 | 13 | 0 | 0 |

The wrong call is a pip row: Django's `urlize` reached through DRF's browsable API. The second
read cleared it at 0.75 on both passes and the matcher gave 0.88, 0.90 and 0.85 across the three
runs; both assumed, without reading DRF, that it carries its own `urlize`. So that row was one
matcher wobble from wrong all along, and pypi is back at 0.95 too. Nine rows had a matcher answer
at or above 0.90 in some run; the second read caught seven. At 0.95 the matcher cleared none of
the 620 in any run. Maven had no wrong call in three runs and keeps 0.90.

That row showed two gaps in what the readers could see. The Claude matcher was given the app
checkout only, though the harness had the dependency's source; and pip source kept `.py` files
only, while DRF 3.15 calls `urlize` from `base.html` and nowhere in its Python. Now pip source
keeps the templates a package ships (`.html`, `.jinja`, `.j2` and the like, and text files under
`templates/`; not docs, tests or static files), and the Claude matcher gets the dependency source
directories (for pip up to 12: the package, its importers, callers and dependents) with a note
that a library or its template may call the entry point for the app. Pip specs are rewritten
once, since their key includes what a source directory holds. Two matcher passes on the same 620
rows, each scored against all three second-read samples:

| Matcher run | `not_reachable` >= 0.90 | >= 0.95 | Pair wrong at 0.90, any second-read sample |
|---|---|---|---|
| Before: original, pass 1, pass 2 | 6, 7, 3 | 0, 0, 0 | 0, 1, 0 |
| With dependency source: pass 1, pass 2 | 3, 2 | 0, 0 | 0, 0 |

The AWX row is now `reachable` (0.8, citing the template line) and the cargo row from the earlier
repeat no longer reaches 0.90. This is the wrong-call side only, on rows two of which motivated the
change. The Opus matcher has not been run with this prompt.

The four confirmation sets were then rerun in full with the new matcher and a fresh second read
on every row it answered `not_reachable` at 0.85 or above (1,109 rows):

| Floor | Scope | 3 Dec, right / wrong | With dependency source | Coverage |
|---|---|---|---|---|
| 0.90 | all | 623 / 0 | 635 / 1 | 0.432 -> 0.440 |
| 0.90 | pypi | 404 / 0 | 400 / 1 | 0.474 -> 0.469 |
| 0.90 | cargo | 141 / 0 | 146 / 0 | 0.551 -> 0.570 |
| 0.90 | maven | 78 / 0 | 89 / 0 | 0.233 -> 0.266 |
| 0.95 | all | 111 / 0 | 97 / 0 | 0.077 -> 0.067 |

So cargo is at 0.90 again (rs2 and rs3 were rerun on their reachable rows only) and maven keeps
it; the match cost 13.5c a row. The pypi wrong call is a different row: Weblate's Pillow EXIF
advisory, matcher 0.90, second read 0.8 in all four samples taken. Both reads rule out the PNG
chunk the advisory names; the route is opening a JPEG, which parses EXIF to read the DPI. That
is a gap in the advisory text, so it has an entry in `advisory_notes.toml` now, and with it the
row and the same advisory's rows in two other apps (which had sat just under the floor) come out
`reachable` from both reads. A fourth app's row (Tandoor), labelled not reachable, did too. Its label had ruled the JPEG
route out as capped at one 64KB segment; segments are appended, and `Image.open` alone on a
crafted 2 MB JPEG takes 5.5s, so it is relabelled reachable. No pair had settled that row. Pypi stays at 0.95: it has had a wrong call at 0.90 in two of the last three
full or reachable-row runs, from two unrelated causes.

Opus's 0.85 did not: on one Weblate `cryptography` row the Opus matcher and the Opus
second read made the same mistake, each at exactly its floor, which is the risk of pairing a
model with itself. Opus stays at 0.95. At 0.90 its pair was 547 / 0 on the fresh sets and
863 / 0 on the first five, but that floor was picked after 0.85 failed on those rows, so it
is not adopted. The Java set hit its spend cap for both models (29.5c a row on Sonnet, 74.8c
on Opus), leaving 101 and 173 of its 377 rows unasked; they count as unsettled. npm, Go, PHP
and Ruby were not run with a Claude matcher.

Override them with `SSVC_FLOOR_<TIER>_REACHABLE` / `SSVC_FLOOR_<TIER>_NOT_REACHABLE`
(tier name, e.g. `WORKSTATION`), or point `SSVC_FLOORS_FILE` at another file in the same
format. A verdict below its floor escalates (in a cascade) or leaves reachability
`unavailable`.

### Holding back a not_reachable (cascade toggles)

Two toggles stop a not_reachable that clears its floor from settling the row. Both are
on by default (since 2026-10-18: r6 and r7 gave 0 false not_reachable with them). A held
not_reachable is never returned: if no later tier settles the row, it stays unresolved.

- Disagreement escalation (off: `--no-escalate-disagreement`,
  `SSVC_ESCALATE_DISAGREEMENT=0`): a not_reachable that contradicts an earlier tier's
  `reachable` goes on to the next tier. The last tier settles as usual.
- Corroboration (off: `--no-corroborate`, `SSVC_CORROBORATE=0`): a not_reachable from a model marked
  `corroborate` settles only when a later tier in its `corroborate_by` roles (split,
  shape, claude) also accepts not_reachable. Another weak endpoint agreeing doesn't count.
  This is for a model whose confidence doesn't separate its right answers from its wrong
  ones, where a higher floor can't help. Qwen answers 0.90 or 0.95 and was wrong at both.
  `split` keeps app code on the machine (claude sees the advisory only), so under
  `--egress machine` corroboration costs tokens, not privacy.
- A confirmed pair settles over an earlier `reachable` (on by default; off:
  `--no-pair-over-reachable`, `SSVC_PAIR_OVER_REACHABLE=0`). This is the one exception to
  disagreement escalation. A not_reachable that needs a second read (the pair ecosystems:
  split, then `claudebare`) is held for that read even when an earlier tier said
  `reachable`, and a confirmed pair settles the row. The reason is the whole-file
  `workstation` tier: its reachable is a veto whose confidence doesn't separate right from
  wrong, and it used to escalate split's not_reachable past both second reads, which then
  had nothing to corroborate. Measured: py9 330 / 0 became 410 / 0; the fresh py11
  177 / 0 (coverage 0.415) became 227 / 0 (0.532); five earlier held-out sets 688 / 0
  became 998 / 2, so the exception costs wrong calls on older sets and is not free.
- An admitted unchecked path (off by default while it is measured; on:
  `SSVC_BARE_UNCHECKED=1`): a `claudebare` not_reachable whose rationale says it left a path
  unchecked (a library or framework that may call the vulnerable code) isn't counted as the
  second read, and the row goes on to `claude`. On the 2026-11-21 rerun, claudebare's
  not_reachables with such an admission were 504 right / 10 wrong, and without one
  1,668 / 4.

all10 (1,045 rows, 941 labelled), `cascade:workstation,split:workstation,shape`:

| Run | False not_reachable | Coverage | Claude spend | Note |
|---|---|---|---|---|
| r4 | 7 | 0.657 | $8.81 | 348 rows lost to the usage limit |
| r5, `--escalate-disagreement` | 4 | 0.763 | $23.01 | no limit hits, so shape ran on every row |
| r6, + corroboration, Opus shape floor 0.85 | 0 | 0.650 | $22.89 | $20.23 of it one-off split specs |
| r7, + registry integrity fallback | 0 | 0.696 | $4.82 | the 96 no-integrity rows get a split answer |
| r9, + reaching parents become triggers | 0 | 0.747 | $1.97 | the connect guard's blanket holds lifted where a parent's route is checked |
| r10, `cascade:jelly,workstation,...` | 0 | 0.748 | $0 (all cached) | 170 rows settle at jelly + workstation; split/shape needed on 169 fewer rows |

r5's four misses: two workstation not_reachables on serve-static (corroboration holds
these), and two shape not_reachables at exactly 0.80 (the Opus shape floor is now 0.85:
on r5 that holds both and costs 20 correct rows).

### Which packages load at all: the `jelly` tier (npm)

`jelly` runs [Jelly](https://github.com/cs-au-dk/jelly) (static analysis, BSD-3-Clause)
once per checkout in `--modules-only` mode. It follows `require`/`import` from every
non-test app source file through a node_modules assembled from pkgsrc (verified tarballs,
source only, nothing installed), and answers at package level:

- the advisory's package (that installed copy) is loaded: `unsure`, with that in the
  rationale. Being loaded says nothing about the vulnerable function;
- it is never loaded and no guard fires: not_reachable 1.0, which needs a second read
  (floors.toml). The workstation model counts as one, and vice versa: a static
  analysis and a model fail in different ways. So `cascade:jelly,workstation,...` settles
  a row both agree on without a claude tier.

A static analysis misses loads it can't see. Each of these makes the answer `unsure`, for
the package and every package on its route from the app:

| Guard | Catches |
|---|---|
| a loaded package with a computed `require` declares a package on the route | sequelize loading its dialect driver (sqlite3 on sirappsec, the prototype's one miss) |
| the app names an unloaded route package in a string, config file, view-file extension, `node_modules/<name>` path or package.json field | `'view engine', 'pug'`, `client: 'pg'`, babel presets, jquery copied to `public/` |
| package.json scripts run it or preload it (`-r`) | `pm2 start` (pm2 really runs in production) |
| a computed `require` in the app, or an app file Jelly can't parse (it drops those silently, exit 0), and the route starts at a direct dependency | parse-server's `AdapterLoader` |
| a package on the route couldn't be fetched and verified, or lost files to size caps | |

Not covered: non-JS code (`.vue`/`.svelte` files are only searched for names), and
packages named by data outside the checkout (environment variables, a database).

Sandboxing: under macOS `sandbox-exec` Node has no network and writes only to the run's
directory. The analysis copy is deleted after each run. Jelly's dynamic (`-d`) and
`--approx` modes execute code and are never used.

Measured (2026-10-19, 0 false not_reachable in both):

| Set | Jelly not_reachable | Right / wrong | Guard-held, labelled | Loaded |
|---|---|---|---|---|
| all10 (guards designed here) | 230 rows (179 labelled) | 179 / 0; 0 of 97 reachable labels | 616 | 476 not_reachable labels, 97 reachable |
| held out: uptime-kuma, parse-server, jsbin | 7 | 7 / 0 | 44, all not_reachable | 408 of 452 rows |

The held-out apps load most of what they install, so Jelly settles little there; its
guards held 44 rows that turned out not_reachable (the cost of safety). On all10, against
r9's recorded answers, Qwen agrees with 170 of Jelly's 230: those rows would settle at the
workstation, without split or shape. Coverage barely moves (+1 row); the gain is claude
calls and time (seconds per app, $0).

### Why the summary tiers never settle `reachable`

`jev` and `local` see that the app uses a package. They don't see whether attacker input
reaches it, or whether an advisory's extra condition holds. Before this rule, their
accepted `reachable` calls were 4 right and 10 wrong across NodeGoat and DVWS-node:
- parsers fed only a server fixture file;
- globs that are app constants;
- options the app never sets.

Over the same advisories, every `not_reachable` they gave above the 0.9 floor was correct.
So their `reachable` now always escalates to claude. That costs roughly 2¢ per advisory, and
a wrong `reachable` only costs triage time. This replaced an earlier Jev precondition
check, which caught unmet options but not untrusted-input questions.

All cases (`cascade:jev,local,claude`, 185 advisories, 112 labelled), 2026-10-11:

| Case | Settled by jev / local / claude | False not_reachable | False reachable |
|---|---|---|---|
| fixtures + adversarial + vlb | 4 / 2 / 15 (1 unresolved) | 0 | 0 |
| real-nodegoat (17 labelled) | 0 / 1 / 16 | 0 | 2 |
| real-dvws-node (73 labelled, blind) | 5 / 21 / 47 | 0 | 1 |

The 3 remaining errors are claude's. They are false `reachable` calls at 0.80-0.95 that
contradict my labels:
- NodeGoat body-parser CVE-2024-45590 (`extended:false`);
- NodeGoat send CVE-2024-43799 (serve-static's directory listener);
- DVWS apollo-server-core GHSA-9q82-xgwf-vj6h (Apollo Server 3 CSRF prevention is opt-in).

I checked all three labels against the exact tarballs in the lockfiles (integrity hashes
matched), and all three hold. Claude reasoned about library internals it couldn't read,
because `node_modules` isn't in the checkout, so it answered from memory.

### The connect guard, and evidence for "doesn't reach"

A spec describes the vulnerable package's entry points; the app may reach it through a
parent instead (mongoose -> mongodb -> bson). Before split or shape settles
not_reachable, the connect guard checks every route package the app imports: the spec
must give it a trigger or clear it in `parents` ("doesn't reach"), or the answer is
`unsure` (`SSVC_SPLIT_CONNECT_GUARD=0` turns the guard off).

Since 2026-10-19 a clearance counts only when it is backed. A clearance is a model's word
about third-party code, and injected package text could steer it:

- backed by the source: the parent never imports another route package, and has no
  computed `require` (`split.route_uses`);
- otherwise a follow-up read (purpose `spec-clears`, once per advisory, saved in the
  spec) must cite every file where the parent imports the route. Each citation is
  checked against the file. If the read now says the parent reaches, with a checked
  step, the parent becomes a via-parent trigger.

Cached split/shape not_reachables are rechecked under the current guard when read
(`recheck`), so a stricter guard needs no new matcher calls. On r10's answers, 460 of the
685 rows split/shape settled not_reachable stay settled; 225 rest on an unbacked
clearance and wait for that follow-up read on the next run (186 calls).

### Known gaps in advisory text (`advisory_notes.toml`)

Some advisories describe their own scope too narrowly, and a reader following the text
rules apps out wrongly: CVE-2024-43800 says it needs untrusted input passed to
`redirect()`, but serve-static redirects by itself on directory requests; CVE-2025-69223
describes aiohttp's server, but the same decompression runs in its client. The register
`src/doublestrain/advisory_notes.toml` records such gaps, and every tier sees a matching
note after the advisory summary (only those rows get a new cache key).

- Notes only widen: the loader refuses `kind` other than `widens` and note text that
  reads as a narrowing ("not affected", "only when", ...). A wrong widening note costs
  triage time; a narrowing one would hide a risk.
- Each note cites the named version's source (`path`, `line`, `quote`);
  `doublestrain advisories check` fetches it (registry-verified) and checks every step.
- File the correction upstream too (`upstream`); once the advisory is fixed, the entry goes.
- Entries come from label reviews on the benchmark apps, so their effect is measured on
  held-out apps. `SSVC_ADVISORY_NOTES=none` turns the register off.

### Advisories about an algorithm, curve or key type (`judges/cryptoalgs.py`)

When an advisory turns on which algorithm, curve, key type or token/certificate format is in
use (SECT curves, `alg` confusion, a weak padding mode), the affected case is often not chosen
in the app's code: it arrives in a key, certificate or token, or is negotiated. A reader who
finds one route restricted (an allow-list of curves for keys in one format) can wrongly stop
there. That was the one wrong call of the Opus matcher pair on the confirmation sets: both
reads saw the key path's curve allow-list and missed that attestation statements carry
certificates whose key is on whatever curve the sender chose.

- Every tier, the bare second read included, gets a note after such an advisory listing the
  routes to account for: keys and certificates parsed from input, an algorithm named in the
  message, negotiated and default algorithms, and libraries doing any of these for the app.
  "A route you have not read is not a route ruled out."
- For pip apps the usage pre-pass also lists where the app and the distributions it imports
  load keys and certificates from bytes, a few per distribution so one large dependency does
  not crowd out the rest.
- Both only widen: they say where else to look and never clear a row. The term match errs
  towards firing. Only matching rows get a new cache key. `SSVC_CRYPTOALG_NOTES=0` turns both off.

Measured on the 336 benchmark rows whose advisory matches (315 labelled not reachable), Sonnet
matcher at 0.90 with the Opus second read at 0.7:

| Run | Matcher `not_reachable` >= 0.90 | Second read >= 0.7 | Pair right / wrong | Coverage |
|---|---|---|---|---|
| Original, notes off | 136 | 221 | 124 / 0 | 0.394 |
| Repeat, notes off, no cache | 137 | 232 | 128 / 1 | 0.406 |
| Notes on | 117 | 230 | 115 / 0 | 0.365 |

The notes make the matcher less often confident (about 20 rows), which costs the pair roughly
10 rows here, 3 to 4 points of coverage on this class; the second read is unchanged in volume.
With notes on, the Opus second read and the Opus matcher both answer `reachable` on the row they
had missed. That is the case the notes were written from, so it is a fix shown on one row, not
a held-out result. The repeat also shows run-to-run variation: 25 rows changed pair outcome
with identical prompts, and its one wrong call is a second read that moved from 0.6 to 0.7,
its floor, on a row reachable only through an opt-in setting. A zero-wrong figure from a single
run has that much play in it.

### Which installed copy

When several versions of a package are installed, the usage pre-pass (and shape's
prompt) lists each copy, the packages that require it, and which copy a bare import in
the app loads. App import sites are evidence only for that copy. The 2026-10-18 label
review found the models' commonest error was reasoning about the wrong copy. Only rows
with a note (579 of 1,497 npm rows) get a new cache key.

## RubyGems: four rounds to a lift

RubyGems was held (`SSVC_NR_UNMEASURED`) until a fresh, blind-labelled set came back with no
wrong `not_reachable` from the pair (`split` at 0.95, `claude` agreeing), the same discipline
as Composer. Each round's misses were fixed generically, then measured on apps nobody had
looked at:

- rb1 (dev, five apps): 246 right, 0 wrong. The DOM/SAX distinction for REXML advisories
  (tree-parser bugs need `REXML::Document`, not the SAX2 or pull parser) came from here.
- rb2 (held-out): 206 / 1. The miss was an httparty SSRF advisory framed around `base_uri`;
  both reads decided "no `base_uri`, nothing to bypass", but the harm the advisory names
  (requests to internal hosts) needs only a user-supplied URL. Fix: an advisory note that
  HTTP-client SSRF advisories are reachable whenever the app hands the client such a URL.
- rb3 (held-out): 210 / 4, all one app's REXML tree-parser rows reached through ruby-oembed,
  a production gem the app's own code never shows parsing XML. Fix: `rubyclients.py`, the
  REXML-bridge detector, which lists production gems that parse through `REXML::Document` (in
  their verified installed source) with the app's call sites.
- rb4 (held-out): 202 / 0. RubyGems lifted as the pair only.

### The connect guard in pair ecosystems

Every pair measurement ran with its ecosystem held, and the hold fires before split's
connect guard, so the guard never ran on the measured answers. After the Composer and
RubyGems lifts it did, and turned measured answers unsure (the first judged RubyGems scans
settled 7 and 13 rows on two apps where the measured pair settles about 39 and 56). Pair
ecosystems now skip the connect guard, as they were measured; cached answers re-read with no
model calls settle as measured, with no false `not_reachable`.

## Bugs in the runtime itself (`runtimes.py`)

A bug in the interpreter, the JVM or the image's sshd is in no lockfile, so OSV never
matches it. `runtimes.py` reads the runtime's version statically and matches it against
`runtime_advisories.toml`, which is curated by hand from the vendors' advisories (six
entries: Ruby2Shell, Java4Shell, three PHP advisories, SSHole). For Ruby, PHP and Java the
version is read in this order:

1. the production Dockerfile's `FROM`, with build-argument defaults substituted. Supported
   images include `ruby`, `php`, FrankenPHP, `eclipse-temurin`, `openjdk`, Corretto, Zulu,
   Semeru, distroless `java17`, and Tomcat, Maven and Gradle tags that name a JDK. The final
   image's own chain ranks first, and a root Dockerfile ranks before a nested one.
2. a version build argument (`RUBY_VERSION`, `PHP_VERSION`, `JAVA_VERSION`) or a
   source-tarball URL, in an image that builds the runtime itself.
3. `Gemfile.lock`, `.ruby-version`, `.tool-versions`, `.java-version` or `.sdkmanrc`; then
   the build target, which only bounds the runtime: composer's `config.platform.php`, or the
   pom's or Gradle's release level.

Dev Dockerfiles and devcontainers are skipped. A tag without a full version, such as
`ruby:3.3` or `eclipse-temurin:17-jre`, floats, so the row says what would make it not
affected. For PHP the image's SAPI counts: an Apache or FrankenPHP image drops the FPM
smuggling bug. An OpenJ9 image (Semeru) gets no Java4Shell row, which is a HotSpot bug.
End-of-life lines the vendor didn't assess are listed as affected with no fix. SSHole is an
Alpine (musl) production image that `apk add`s openssh; apk picks the version at build time,
so that row always floats on the image's Alpine branch.

**Reachability by rule.** An advisory can name dependencies that reach the bug in their
default configuration: Rails and Sinatra for Ruby2Shell, java-jwt for Java4Shell. A
production dependency on one makes the row reachable by rule (`reach_source`
`runtime-rule`) with no model call. For SSHole the rule reads the image itself: it must
give an account a real password, and it must not turn off `PasswordAuthentication`. A
condition no repo can show, such as Java4Shell's AVX-512 host CPU, is stated in the row.
Other runtime rows go to the judges with the advisory's symbols.

A runtime row never fetches package source (there is no fetch of a gem called `ruby`), and
its not_reachable never settles alone, whatever `SSVC_NR_UNMEASURED` says: there is no
measured floor for these rows. On the 94 blind-labelled runtime rows (59 of them in the
public cases) the harness claude settled 56 reachable, 20 of them by rule, with one false
reachable; raw not_reachable at 0.7 or above was 22 with 2 wrong (claude) and 27 with 2
wrong (claudebare), all four misses on the PHP-FPM smuggling advisory. The PHP-FPM labels
were re-read on 2026-11-21 after the advisory was rechecked (it needs a request body the
app leaves unread).

## Earlier warning: vendor advisories and fix commits

Most scanners read OSV, which imports the reviewed global GitHub Advisory Database, and
that lags the vendor. Next.js 16.4.1 (2026-10-14) fixed two critical unauthenticated RCEs;
the vendor's repository advisories were published four minutes after the release, and the
global database listed them on 2026-10-22. The 2026-11-03 release (seven advisories with
CVEs) was in no database a week later. Registries carry no security flag on a release.

Tier 1 (`repoadv`): each dependency's repository advisories that cover the locked version
and that OSV doesn't list. Reviewed data wins: an advisory OSV knows is never taken from the
vendor copy, because old repository advisories carry sloppy maintainer ranges (`>= 10.0.0
<= 15.5.27`, `< 16.3.?`). Ranges are read tolerantly; a placeholder bound is an interval, and
an unreadable range counts as covering and is flagged.

Tiers 2 and 3 (`patchadv`, `--patch-first`): for direct production dependencies, newer patch
releases on the locked line, read when the release notes mention security (tier 2) or the
package is on `SSVC_PATCH_WATCH` (tier 3). Each release is diffed from the previous one and
skipped when OSV or the vendor already names it patched. Deterministic checks come first:
version bumps, test-only and manifest-only commits are skipped, and a commit that raises a
*runtime* dependency (read from the manifest at that commit) past a version with known
advisories is a security bump with no model call. The rest go to a model as untrusted input.

In a monorepo, a commit is dropped only when every file it touches is in a sibling package
or never ships (root files, CI, tests, examples, docs). The first rule kept only commits
inside the package's own directory; rescoring the Next.js replay showed it would have
missed 16.2.6, whose middleware-bypass fix touched only `crates/` (Turbopack ships inside
`next`).

Replay over every Next.js 16 patch release, graded against the vendor's advisories naming
each patched release: 15 of 15 security releases flagged from the diff alone (50
advisories), 4 of 28 releases with no advisory. One of those is a dependency bump that takes
sharp's own security fix, which Next.js filed no advisory for; the others read like
undisclosed hardening. This is a development result: the prompt was written after looking at
Next.js.

Held-out replay: Vite, chosen before any of its diffs were read (of ten npm frameworks, the
one whose repository advisories name the most patched releases since 2025-05-01), classifier
frozen at the code above. 75 patch releases, 22 named patched by an advisory. With the scoping
rule the scan had when the run started (commits inside `packages/vite` only): 20 / 22 security
releases, 9 / 53 others. Rescored from cache with the sibling rule (written before the Vite
results were seen): 20 / 22, 12 / 53. The rule gained no recall here, and its three extra
flags are dependency bumps in `playground/`, Vite's test apps: a bump should count only in the
shipped package's own manifest, and `playground/` belongs with the directories that never
ship. That fix comes after the held-out result, so it needs another held-out project to be
measured. The two misses are one advisory (RCE through the `__vite-browser-external` virtual
module) fixed by bumping Rolldown, which carries no advisory of its own: the fix is in another
package, so no Vite commit shows it. Of the other flags, three are shipped-dependency bumps
that take a known CVE fix and six are dev-server hardening (files outside `server.fs.allow`,
reflected XSS on the base-redirect page, ReDoS in transform filters, terminal escapes in
forwarded logs) that the model read as security fixes; none has a Vite advisory.

The bump-rule fix that followed (a dependency bump counts only in the shipped package's own manifest;
`playground/` joins the never-ship directories) took Vite to 9 / 53, unchanged at 20 / 22; Vite is a development set
for it. Its held-out check was the next project by the same selection rule, Hono, code frozen: 97 patch releases,
23 / 23 security releases flagged (56 advisories), 9 / 74 releases without an advisory (most read as undisclosed
hardening: SSE CR/LF injection, prototype pollution, an Accept-header ReDoS, JSX attribute XSS; about five at the
0.60 floor read as plain bug fixes), $6.18.

## The second read: why it stays Opus, and when it is asked

On a development set Sonnet gave the same answers as Opus as the pair's second read, for about a third of the cost,
so it was measured on the five final held-out sets (2,153 advisories; the same rows, flags and prompts as the Opus
runs). Opus: 948 set aside, 0 wrong. Sonnet: 949, 2 wrong, at 28% of the cost: a rustls denial of service reached
through sqlx's TLS socket (`complete_io` on every poll), and a URI host-validation advisory reached through the
PSR-7 factory Laravel's HTTP stack discovers; Opus caught both. With Sonnet held to 0.9 (a floor chosen after seeing
these results) it made no wrong calls but set aside 436. Cascading Sonnet into Opus doesn't pay either: Sonnet as a
filter in front of Opus cost more than Opus alone (it agrees with split on nearly every row Opus would settle).

The same measurement showed the shipped cascade asking the second read on every row, though in a pair ecosystem
its answer only matters when split holds a not_reachable at its floor: its own not_reachable can't settle there
alone, and its reachable grades the same as no answer. The cascade now skips it otherwise. Re-run from cache on
three Rails apps (349 rows in both runs): no decision changed, the same 131 rows set aside, second-read calls
349 to 140; the only loss is the second read's "reachable" explanation on rows that grade the same without it.

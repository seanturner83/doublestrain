<picture><source media="(prefers-color-scheme: dark)" srcset="assets/doublestrain-mark-dark.svg"><img src="assets/doublestrain-mark.svg" width="72" alt="doublestrain mark: two strands, two independent reads, meeting in one decision"></picture>

# doublestrain

*Double straining: pouring a cocktail through the Hawthorne strainer and a fine strainer at
once, so nothing gets into the glass that shouldn't. Here, an advisory is set aside as
"not reachable" only after it has been through two independent reads.*

Grades dependency advisories (from a lockfile scan, or Dependabot bumps) into SSVC's
**Act / Attend / Track**, using whether the vulnerable code is actually reachable in your
app. Models supply that reachability fact with evidence; a fixed decision tree
(`ssvc.py`) makes the call, from three facts: exploitation (CISA KEV, FIRST EPSS),
reachability and exposure. Every fact records where it came from (`reach_source`), and
model verdicts only count when they clear acceptance floors measured against labelled
apps (`judges/floors.toml`). A wrong "not reachable" hides a risk, so that direction is
held to the stricter standard throughout.

What's in the box:

- `src/doublestrain/ssvc.py`: the decision tree (`grade`, `grade_all`).
- `src/doublestrain/osv.py`, `npmlock.py`, `lockyaml.py`, `cargo.py`, `gomod.py`, `pylock.py`, `composer.py`,
  `rubygems.py`: lockfiles (npm's package-lock, pnpm, Yarn v1 and Berry, Bun; pip; Cargo; Go;
  Composer; Gemfile.lock) to OSV advisories to candidates. `sweep.py`: sweep JSONL records to
  candidates; the exposure map.
- `src/doublestrain/drain.py` (`doublestrain drain`): an organisation's open Dependabot alerts,
  read with a read-only token, as one record per repo, manifest, package and locked version,
  joined to the open Dependabot pull request that fixes it. The records go through the same
  judges, feeds, tree and report as a scan. The manifest path decides the app in a monorepo,
  and an exposure map keyed by `repo` or `repo:subdir` gives each app its exposure. Alerts the
  map doesn't cover, and alerts whose locked version can't be read, are listed. Labelling,
  commenting on and closing pull requests are off unless asked for (`--apply`, `--dry-run`).
- `src/doublestrain/imagedeps.py`, `approots.py`: what the app's Dockerfile installs and
  builds counts as production (Python groups and extras, local projects, `cargo build`
  lines), whatever the group or file is called.
- `src/doublestrain/cargofeat.py`: Cargo feature resolution over the manifests, so a
  locked crate the deployed binary never compiles (an optional dependency no enabled
  feature turns on, a Windows-only target) is known as such.
- `src/doublestrain/jvmjars.py`, `jvmcallers.py`: JVM apps don't commit lockfiles, so the
  deployed classpath is read from the released artifact (a distribution tarball or zip, a
  fat jar, a war): every jar's Maven coordinates, checked against Maven Central's sha1.
  `jvmcallers` builds a call graph from the release's bytecode and walks back from the
  advisory's classes to the app's own code, so a trigger inside a library the app calls
  is visible to the judges.
- `src/doublestrain/names.py`: one rule per ecosystem for "is this the same package?"
  (PEP 503, Cargo's `-`/`_`, Maven `group:artifact`, Composer `vendor/name`).
- `src/doublestrain/repoadv.py`: the vendor's own advisories before the databases have them.
  For each dependency, its GitHub repository (from registry metadata; for Maven, the POM's
  `scm`) and the repository's published security advisories that cover the locked version but
  that OSV doesn't list yet. Next.js's critical fixes of 2026-10-14 had vendor advisories four
  minutes after the release and reached the global database eight days later. Once OSV lists an
  advisory, the vendor copy is dropped.
- `src/doublestrain/patchadv.py` (`scan --patch-first`): security fixes with no advisory at all.
  Newer patch releases of direct production dependencies are read when their notes mention
  security or the package is on `SSVC_PATCH_WATCH`: deterministic checks first (test-only,
  version-bump and manifest-only commits skipped; a runtime dependency bump that takes a known
  fix needs no model), then a sandboxed model reads the fix commit as untrusted input. Its
  findings are graded as provisional advisories, badged as such.
- `src/doublestrain/report.py` (`scan --report`): one self-contained HTML page per scan, with
  the SSVC decision funnel and the evidence for every row; no external URLs.
- `src/doublestrain/redact.py`: credential-shaped strings are removed from every judge's
  output before it is stored or reported.
- `src/doublestrain/judges/rubyclients.py`: production gems that parse untrusted XML through
  REXML's tree parser (actionpack-xml_parser, ruby-oembed, crack, ...), with the app's call sites.
- `src/doublestrain/judges/phpclients.py`: a framework default the app's code doesn't show:
  Laravel's HTTP client gives every Guzzle client it builds a cookie jar. For Guzzle rows the
  note cites the installed framework's source and lists the `Http::` call sites in the app
  and in its installed production packages.
- `src/doublestrain/judges/`: the reachability tiers, run as a cascade
  (`cascade:a,b,...`), each answer cached on disk (`SSVC_JUDGE_CACHE`):
  - `govulncheck`: Go call-graph reachability, sandboxed (type-checks, never builds or runs).
  - `jelly`: which npm packages the app can load at all ([Jelly](https://github.com/cs-au-dk/jelly)
    static analysis, sandboxed); settles `not_reachable` only with a second read.
  - `local` / any named OpenAI-compatible endpoint (LM Studio, llama.cpp, Ollama, vLLM):
    a grep summary plus numbered source excerpts, one JSON-schema verdict, no tools.
    Endpoints never settle `reachable`; an off-network endpoint is refused unless it is
    https and `SSVC_<NAME>_ALLOW_CODE_EGRESS=1`. `SSVC_<NAME>_HEADERS` (a JSON object) adds
    request headers, e.g. a hosted endpoint's zero-retention switch.
  - `split`: claude reads only the dependency's verified source and writes a trigger
    spec; a local endpoint matches it against the app. App code stays on your machine.
    `split:claude` matches with `claude -p` in the checkout instead, for a setup with no local
    endpoint (app code then goes to Anthropic; unmeasured, so it always needs a second read).
  - `shape`: claude sees the dependency source plus abstracted call shapes from the app.
  - `claude`: `claude -p` in the checkout, read-only tools, `--restricted`.
  - `claudebare`: Opus alone, the same confined call given only the app and the advisory. Only
    as split's second read: its `not_reachable` settles nothing alone.
  - `jev`: an optional hosted classifier (TypeSafe's Jev API; needs its own key).
- `src/doublestrain/feeds/`: CISA KEV and FIRST EPSS, cached (`docs/running.md`, "Exploit signals").
- `src/doublestrain/reach.py`: applies an accepted verdict to a candidate.
- `src/doublestrain/harness/`: `doublestrain run`, `doublestrain score`, `doublestrain compare`;
  `doublestrain scan` grades one repo; `doublestrain usage` summarises the model-call
  ledger; `doublestrain dashboard` serves a live local view of runs, the funnel and
  model traffic (127.0.0.1 only, no prompt or answer text). `doublestrain --help` lists every command; each is also installed as
  `ssvc-<command>`. Configuration is `SSVC_*` environment variables, caches live under
  `~/.cache/ssvc-triage`.
- `cases/`: labelled apps. Each has `case.json`, plus `fetch.sh` for third-party checkouts.

## Quickstart

```sh
uv sync
# grade one app's dependency advisories (OSV + KEV/EPSS); no reachability judge:
uv run doublestrain scan path/to/app --judge null --exposure public-internet
# with judges: local/LAN models first, claude only on what they can't settle,
# app source never leaving your network except as abstracted call shapes
export SSVC_PKGSRC=1 SSVC_WORKSTATION_BASE_URL=http://<your-llm-host>:1234/v1
uv run doublestrain scan path/to/app --egress shape \
    --judge cascade:jelly,workstation,split:workstation,shape
# a JVM app: point it at the release it ships (its jars are the classpath)
uv run doublestrain scan path/to/checkout --artifact path/to/app-1.2.3.tar.gz \
    --first-party org.example --judge cascade:workstation,split:workstation,claudebare
# a shareable HTML report, plus vendor advisories and fix commits not yet in any database
uv run doublestrain scan path/to/app --patch-first --report
# every open Dependabot alert in an organisation (a read-only token is enough), judged in
# the local clones under ~/src and graded with each app's exposure
export SSVC_GITHUB_TOKEN=...
uv run doublestrain drain --org your-org --checkouts ~/src --exposure-map exposure.tsv \
    --judge cascade:jelly,workstation,split:workstation,claudebare,claude
# what it would label, comment on and close; add --apply labels (etc.) and drop --dry-run to do it
uv run doublestrain drain --org your-org --checkouts ~/src --exposure-map exposure.tsv --dry-run
```

`doublestrain scan` writes `runs/scan-<ts>-<name>/` with a digest (Act first), every grade with
its reason and reachability source, and a summary. Unresolved reachability grades like
`reachable`: no signal is never treated as safety. `doublestrain drain` writes the same
files to `runs/drain-<ts>-<name>/`, with the alert numbers, alert links and pull request on
each row and a funnel per repo. `docs/running.md` covers the backends each tier needs, the
drain and the run harness.

## Results

Ten deliberately vulnerable or real npm apps (1,045 advisory rows, 941 labelled),
`cascade:workstation,split:workstation,shape` (Qwen 3.8 27B on a local GPU box for the
workstation and the matcher, Claude for specs and shapes):

| Run | False not_reachable | Coverage | Note |
|---|---|---|---|
| r4 | 7 | 0.657 | floors only (348 rows lost to a usage limit) |
| r6 | 0 | 0.650 | + disagreement escalation and corroboration |
| r9 | 0 | 0.747 | + registry integrity fallback, parent triggers |
| r10 | 0 | 0.748 | + `jelly` first: 170 rows settle without a Claude tier |

Five Go apps (145 labels): govulncheck alone 0 false not_reachable at 0.959 coverage;
`split` 128 right, 0 wrong.

Python, Rust and JVM apps, labelled blind (each set's disputed labels re-read and decided
2 of 3). The pair is `split` (Claude spec, local matcher) with `claude` (Opus) agreeing on
the `not_reachable`; coverage is the share of `not_reachable` labels it settles. The last two rows
use the second read now recommended, Opus alone (`claudebare`), the last with `claude` after it:

| Set | Apps / rows | Pair right / wrong | Coverage |
|---|---|---|---|
| Python held-out (py8) | 5 / 564 | 260 / 0 | 0.560 |
| Rust dev (rs1) | 5 / 283 | 159 / 0 | 0.624 |
| Rust held-out (rs2) | 5 / 320 | 155 / 1 | 0.596 |
| Rust held-out (rs3) | 5 / 344 | 166 / 0 | 0.574 |
| JVM dev (jv1, published cases) | 4 / 422 | 130 / 2 | 0.369 |
| JVM (jv2, published cases) | 3 / 288 | 100 / 1 | 0.395 |
| JVM jv2 after the call-graph fixes, split >= 0.90 | 3 / 288 | 178 / 0 | 0.704 |
| JVM held-out (jv3, published cases), split >= 0.90 | 4 / 246 | 129 / 1 | 0.620 |
| the same, with the deserialization-gadget rule | 4 / 246 | 129 / 0 | 0.620 |
| JVM held-out (jv4, published cases), split >= 0.90, gadget rule | 4 / 261 | 131 / 0 | 0.575 |
| PHP dev (php1, published cases) | 5 / 320 | 95 / 0 | 0.408 |
| PHP held-out (php2, published cases), before the cookie-jar note | 2 / 94 | 42 / 1 | 0.532 |
| PHP held-out (php3, published cases), cookie-jar note | 4 / 247 | 69 / 0 | 0.381 |
| PHP held-out (php4, published cases), + package call sites | 2 / 119 | 40 / 0 | 0.426 |
| RubyGems dev (rb1, all five apps) | 5 / 675 | 246 / 0 | 0.451 |
| RubyGems held-out (rb2, all five), before the httparty SSRF note | 5 / 697 | 206 / 1 | 0.426 |
| RubyGems held-out (rb3, all five), httparty note | 5 / 633 | 210 / 4 | 0.451 |
| RubyGems held-out (rb4, all five), + REXML bridges | 5 / 533 | 202 / 0 | 0.454 |
| Python held-out (py9, not published yet), `claude` second read | 4 / 833 | 408 / 2 | 0.583 |
| the same, `claudebare` second read | 4 / 833 | 409 / 1 | 0.584 |
| the same, `claudebare` then `claude` | 4 / 833 | 412 / 1 | 0.589 |

pip, Cargo, Maven, Composer and RubyGems now settle as that pair only (Maven with split at
0.90, Composer and RubyGems at 0.95). On Maven a
`not_reachable` never settles for a Java deserialization gadget (the advisory's code is a
`readObject`/`readResolve`/`readExternal`): the JDK calls those by class name, which no call
graph sees. jv3's one miss was such a gadget; on jv4, the first fresh set for the rule, it
caught nothing and held back one right answer. jv4's matcher was the same Qwen 3.8 27B
served by a hosted endpoint (zero data retention) rather than the local box; on jv3 the
two agreed on 81% of rows and the hosted one settled slightly more, with the same one
miss. Five JVM cases from these sets are not published yet, so the JVM rows above count
only the published ones. On PHP, every miss was a Guzzle cookie advisory behind Laravel's
HTTP client, which always turns Guzzle's cookie jar on: php2's misses led to the
cookie-jar note, php3's (an `Http::` call inside an installed package) to the package
scan. On all five php4 apps, published or not, the pair was 118 right, 0 wrong. Seven PHP
cases are not published yet, so the PHP rows count only the published ones. On RubyGems,
rb2's miss led to a note that an HTTP-client SSRF advisory is reachable whenever the app
hands the client a user-supplied URL, and rb3's four (one app's rexml rows, reached through
ruby-oembed) to the REXML-bridge detector; rb4 came back clean. The RubyGems rows count all
five apps of each set; eight of those twenty apps are published so far.

py9 is a fresh Python set (four apps, 833 labels) run after every floor was fixed. Its one
miss with either second read is an aiohttp row whose client shares the server's parser: the
spec named only the server route, and both second reads agreed. Opus alone as the second read
matched the harness `claude` on the five earlier held-out sets too (954 / 0 against 948 / 0) at
about half the cost per read, so it is the recommended second read. Alone it is not safe (19
wrong in 2,153 rows at 0.7), so it settles only as split's partner. The harness `claude`
stays as the last tier: on pypi it sees only the split `not_reachable` rows `claudebare` won't
confirm (6 on py9, 3 settled right, none wrong), and on npm, where split settles alone and
`claudebare` is never asked, it settles the rows split left open (held-out npm: 104 / 1 by
`claude`, 146 / 2 for the cascade, against 42 / 1 with `claudebare` last). The recommended
cascade is `jelly,workstation,split:workstation,claudebare,claude`. On held-out npm apps, Opus reading the
app directly settled more rows than `shape` (131 against 45, both with 0 wrong), so `shape`
belongs in the cascade only under `--egress shape`.

### Earlier warning

Scanners read the reviewed advisory databases, which lag the vendor. On Next.js 16, from
the diff alone and graded against the vendor's own advisories naming each patched release,
`patchadv` flagged 15 of 15 security releases (50 advisories) on the day they shipped, and
4 of 28 releases with no advisory (one a dependency bump that pulls in another package's
security fix, others reading like undisclosed hardening). That is a development result:
the classifier's prompt was written after looking at Next.js.

Held out: Vite, chosen in advance by a fixed rule (of ten npm frameworks, the one whose own
advisories name the most patched releases), with the classifier frozen. Over its 75 patch
releases since May 2025: 20 of 22 security releases flagged (36 advisories) and 12 of 53
releases with no advisory. Both misses are one RCE whose fix arrived as a bump of a bundled
dependency (Rolldown) that has no advisory of its own, which a fix-commit reader can't see.
Of the 12 flags, 3 are false alarms (dependency bumps in `playground/` test apps, which
never ship), 3 are bumps of shipped dependencies that take a known CVE fix Vite filed no
advisory for, and 6 are dev-server hardening the model read as security fixes (not
independently verified). $9.52 for the replay. The bump rule was then fixed (a bump counts only
in the shipped package's own manifest; `playground/` never ships) and checked on the next project by the same
rule, Hono, code frozen: 23 of 23 security releases flagged (56 advisories), 9 of 74 releases with no advisory,
$6.18. Every change and its measurement is in `docs/design.md`.

## Labels and data

- **The labels are AI-made.** Every `expect` in `cases/` was written by a Claude model
  reading the app and the dependency source (`labelled_by` says which, and when), most of
  them blind to the judges' verdicts. Some were reviewed and corrected; none is a human
  ground truth. Treat the measured error rates as agreement with those labels.
- **Third-party apps** are not vendored: `cases/<id>/fetch.sh` clones each at the pinned
  commit it was labelled against (`for f in cases/*/fetch.sh; do sh "$f"; done`).
  Nothing in them is built or run.
- **Advisory text** in the case files and in reports comes from [OSV](https://osv.dev)
  (including the GitHub Advisory Database), licensed
  [CC-BY 4.0](https://creativecommons.org/licenses/by/4.0/); KEV is CISA's catalogue,
  EPSS is FIRST's. Fixture enrichment values in the shipped cases are not live data.
- **Network use:** OSV gets package names and versions, KEV/EPSS get CVE ids, the npm
  registry / Go proxy / crates.io / PyPI / Maven Central get names and versions; a
  Composer package's source is fetched from the git host composer.lock names (GitHub,
  GitLab, Bitbucket, Codeberg: `SSVC_COMPOSER_GIT_HOSTS`) at the pinned commit (Maven
  Central also serves the published `.pom` and `-sources.jar` for identified jars). Vendor
  advisories and fix commits come from the GitHub API (repository names, release tags and
  commit ids; read-only, cached), and RubyGems.org gets gem names and versions. What each judge tier sends is in
  `docs/data-handling.md`.

## Limitations

- **Small benchmarks.** Floors and results come from ten npm apps (most built to be
  vulnerable), three held-out npm apps labelled only where the Jelly check needed it, five
  Go apps, and five-app Python, Rust, JVM and PHP sets of real self-hosted software. Real
  codebases will hit cases these don't.
- **AI-made labels** (see "Labels and data"): measured error rates are agreement with
  them.
- **Ecosystems differ in how far they are measured.** npm: every tier. Go: govulncheck
  and `split` measured. pip, Cargo, Maven, Composer and RubyGems: `split` with `claude` or `claudebare` agreeing (see Results);
  every other tier's `not_reachable` is held there (`SSVC_NR_UNMEASURED`).
- **JVM inventory needs the release.** A checkout alone doesn't say which jars ship, so
  `--artifact` takes the distribution, fat jar or war the app releases. Jars are
  identified by their embedded coordinates or a Central sha1 match; a rebuilt jar is kept,
  marked unverified. The bytecode call graph is a class-hierarchy approximation: reflection
  and framework dispatch by name are not followed, so "no caller found" is evidence, not
  proof.
- **Jelly's held-out sample is small:** 7 `not_reachable` rows on three apps (all right),
  so it settles nothing without a second read. It does not see non-JavaScript code
  (`.vue`/`.svelte` files are only searched for package names) or packages named by data
  outside the checkout. Its sandbox is macOS `sandbox-exec`; elsewhere it runs unsandboxed
  (static analysis, but still parsing untrusted code).
- **Models vary run to run:** the measured local model changed about 9% of its answers
  between two runs at temperature 0. That is one reason a weak model's `not_reachable`
  needs a second read.
- **Prompt injection** in package source can try to steer a model's verdict. Tools are
  read-only and confined, clearances need checked evidence, and weak models need a second
  read, but a forced wrong `not_reachable` remains the residual risk.
- **Vendor advisories and fix commits are unreviewed.** A vendor advisory's version range is
  written by the maintainer (read tolerantly; an unreadable range counts as covering). A
  provisional advisory from a fix commit is a model's reading of a diff, badged as such and
  then graded like any other advisory; a manipulated commit can at worst hide a fix (no
  provisional advisory) or make one look less urgent.
  Only GitHub-hosted projects publish repository advisories.
- **Exposure is an input.** Without `--exposure`, an app is `unknown`, which grades
  conservatively; the tool doesn't discover how an app is deployed.

## Security

Dependency packages are treated as hostile bytes: integrity-verified before parsing,
never installed or executed, extracted with traversal, link and size checks. Claude runs
`--restricted` with read-only tools. govulncheck and Jelly run sandboxed. Model text in
package files is data, not instructions; a wrong `not_reachable` is the costly error, so
every model's `not_reachable` is held to a measured floor and, for weaker models, a second
read. Details: `docs/data-handling.md`, `docs/design.md`. Reporting: `SECURITY.md`.

## Docs

- `docs/talks/2026-11-12-csa-uk-agm.pdf`: "Triage that knows what's reachable", the slides from the Cloud
  Security Alliance UK Chapter AGM (12 November 2026). The opening and funnel figures come from five apps, four
  of whose cases aren't published yet, so they can't all be reproduced from `cases/`. Updated 13 November with the
  held-out result for a Sonnet second read (it made two wrong `not_reachable` calls; the second read stays Opus).
- `docs/design.md`: acceptance floors, cascade toggles, the jelly tier, the connect guard.
- `docs/data-handling.md`: dependency source, egress modes, call shapes.
- `docs/running.md`: backends, exploit signals, the harness, tests.

## Licence

Code: [Apache License 2.0](LICENSE) (see also [NOTICE](NOTICE)). Case data under `cases/`:
[CC-BY 4.0](cases/LICENSE.md), including OSV advisory text (CC-BY 4.0).

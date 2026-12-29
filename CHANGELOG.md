# Changelog

## Unreleased

- **Trunk work from 17 to 21 November 2026, published late.** These changes were made and measured then and
  never ported here:
  - **Runtime advisories (`runtimes.py`, `runtime_advisories.toml`).** Bugs in Ruby, PHP, the JVM or an
    Alpine image's sshd are in no lockfile. The runtime's version is read from the production Dockerfile or
    version files and matched against a hand-curated register; a production dependency the advisory names
    makes the row reachable by rule, and a runtime not_reachable never settles alone. The public Ruby, PHP
    and Java cases gain 59 blind-labelled runtime rows. See docs/design.md.
  - **A confirmed pair settles over an earlier `reachable`, by default** (`--no-pair-over-reachable`,
    `SSVC_PAIR_OVER_REACHABLE=0`). py11 177 / 0 became 227 / 0; five earlier held-out sets 688 / 0 became
    998 / 2.
  - **`SSVC_BARE_UNCHECKED=1`** (off by default): a second read that admits an unchecked path doesn't count.
  - **Split holds from 0.90 on composer and rubygems, as a pair.** Marked as still being measured.
  - **Endpoint tiers retry 429, 5xx and dropped connections; a 401 or 402 stops the run** (exit 3, no
    partial report). The usage ledger records `http_status`.
  - **A spent Claude budget is reported:** `claude_spend` in `summary.json`, a `BUDGET:` line, exit 4.
  - **`--prod-only`: a deploy-named requirements file is production,** and dev-context edges don't leak in.
  - **The lockfile YAML reader handles literal block scalars** (pnpm's multi-line deprecation messages).
  - **The JVM callers note is the same on every run** (the call graph is walked in sorted order).
  - **Labels:** one OpenProject nokogiri row relabelled not_reachable on a 2-of-3 re-review.
- **Advisory notes: five aiohttp advisories whose code the client also runs.** Written and checked on
  2026-11-17 and never ported here: CVE-2025-69229, CVE-2026-54277, CVE-2026-54274, GHSA-2g87-pp6c-29x5 and
  CVE-2026-128128 describe a server, while the client parses responses and WebSocket frames with the same code.
- **Tandoor's Pillow EXIF row relabelled reachable.** Opening a JPEG runs the loop and Exif segments are
  appended, not capped at one; timed at 5.5s for a 2 MB file with `Image.open` alone.
- **`split:claude` Sonnet matcher: cargo floor is 0.90 again; pypi stays at 0.95.** With the matcher reading
  dependency source the four confirmation sets were rerun in full: pair at 0.90 635 right / 1 wrong (cargo
  146 / 0, maven 89 / 0, pypi 400 / 1), coverage 0.440 against 0.432 before.
- **Advisory note: the Pillow EXIF advisory (CVE-2026-96643) is reached by opening a JPEG.** The text names the
  PNG `eXIf` chunk; `Image.open` on a JPEG runs the same loop. Both reads had cleared three apps on the PNG
  route, one of them above the floors.
- **The Claude matcher can read dependency source, and pip source keeps templates.** A wrong call on a Django
  `urlize` row came from a route no reader could see: DRF 3.15 calls `urlize` from `base.html` only, pip source
  kept `.py` files only, and the `split:claude` matcher was given the checkout alone. Pip source now keeps the
  templates a package ships, and the matcher gets the dependency source directories with a note that a library
  or its template may make the call for the app. Pip source is fetched again and pip specs rewritten once. On
  the 620 rows labelled reachable, two matcher passes gave 3 and 2 `not_reachable` answers at 0.90 or above
  (before: 6, 7, 3) and no wrong pair call against any of three second-read samples (before: 0, 1, 0). Floors
  are unchanged: coverage with the new prompt is not measured yet.
- **`split:claude` Sonnet matcher: cargo and pypi floors back to 0.95.** A no-cache repeat of 336 measured rows
  gave one wrong pair call on cargo at 0.90 (matcher 0.93; the second read moved from 0.6 to its 0.7 floor).
  Two further passes over all 620 rows labelled reachable gave one on pypi (Django `urlize` through DRF: second
  read 0.75 both times, matcher 0.88, 0.90, 0.85 across runs). The entry needs zero wrong at its floor, so 0.90
  now holds on maven only; at 0.95 the matcher cleared none of the 620 in three runs.
- **Advisories about an algorithm, curve or key type get a note on where the algorithm comes from.** The one
  wrong call of the Opus matcher pair was a curve advisory where both reads saw a curve allow-list on the key
  path and missed certificates parsed elsewhere. Every tier now gets a note after such an advisory listing the
  routes to account for (keys and certificates from input, an algorithm named in the message, negotiated and
  default algorithms, libraries acting for the app), and for pip apps the pre-pass lists where keys and
  certificates are loaded from bytes. Widening only. On the 336 matching benchmark rows the Sonnet pair went
  from 124 right / 0 wrong (a no-cache repeat: 128 / 1) to 115 / 0: about 10 rows of coverage on this class, and
  both Opus reads now find the missed route. `SSVC_CRYPTOALG_NOTES=0` turns the notes off.
- **Suspected malware without Jev: Claude clears what the text pre-filter over-flags.** With Jev unreachable the
  pre-filter alone decided, and it matches ordinary advisories (pip CVE-2026-13346, "malicious package indexes",
  came out `SUSPECTED-MALWARE` and Attend). Now a pre-filter match with no Jev answer goes to `claude -p` with
  Jev's question (advisory text only), in runs whose judge spec already uses Claude; only a confident
  "vulnerability" clears. On 92 pre-filter matches from 4,244 cached advisories it cleared all 84 ordinary ones and
  kept all 8 compromised releases, about 1c each. The pre-filter also stops counting "malicious package" where the
  next words make it the attacker's source, and result rows now carry `malware_hints` and `malware_check`.
- **GitHub App installation tokens are accepted.** The token check allowed only 20-255 letters, digits and
  `_`, so the newer installation tokens (hundreds of characters, with `.` and `-`) were dropped and the
  drain reported "no GitHub token". It now takes 20-1024 of letters, digits, `_`, `.` and `-`, says so
  once on stderr (length only, never the value) when a token is set but ignored, and the credential
  redaction covers the longer shape.
- **`split:claude`: split's app match by `claude -p`, for running the pair with no local endpoint.**
  `split:claude` (or `SSVC_SPLIT_MATCHER=claude`) keeps the spec step and replaces the endpoint matcher
  with a `claude -p` call confined like `claudebare` (read-only tools, `--restricted`, the app checkout
  as the working directory), given the same pre-pass, spec and schema. `SSVC_SPLIT_MATCHER_MODEL` is
  `sonnet` (default) or `opus`. Floors key on the model id that answered; a
  Claude-matched `not_reachable` runs on split's floors and needs a second read in every ecosystem,
  inside a cascade or not (`floors.toml` `[role."split:claude"]`). App code goes to Anthropic, so it is
  refused under every `--egress` mode but `any`. Match calls are in the usage ledger (purpose `match`).
  Measured on five sets (2,367 labelled rows) as the pair with `claudebare`: Sonnet 300 right / 0 wrong
  (coverage 0.152, 9.2c a row), Opus 264 / 0 (0.134, 18.8c), against 1,150 / 1 (0.584, 4.4c) for the
  Qwen-matcher pair. Both have a `floors.toml` entry, still needing the second read.
  Lower floors read off those rows (Sonnet 0.90: 983 / 0; Opus 0.85: 1,369 / 0) were then fixed and run on
  four fresh sets (1,666 rows): Sonnet 623 / 0 (coverage 0.432), so its floor is now 0.90 on pypi, cargo
  and maven; Opus 928 / 1 (matcher and second read, both Opus, shared one miss), so it stays at 0.95.
- **`doublestrain drain` (`ssvc-drain`): the Dependabot drain is back as an input.** It reads an
  organisation's open Dependabot alerts (`--org`) or named repositories' (`--repo`, repeatable) with a
  read-only token (the security manager role is enough), links each to its open Dependabot pull request by
  ecosystem, package and manifest directory, and writes one record per repo, manifest path, package and
  locked version with all its GHSA and CVE ids. The records go through the same judges, KEV/EPSS, tree and
  report as `scan` (`scan.py` now exposes that path as `judge_records`, `grade_rows` and `write_run`); each
  advisory on a record is judged separately, and the package version is `not_reachable` only when all of
  them settled so.
  - Monorepos: the alert's manifest path decides the app. `--exposure-map` (TSV or TOML) takes `repo` and
    `repo:subdir` keys, longest directory prefix first, then the bare repo; alerts the map misses are
    graded `unknown` and reported by key (`map-misses.tsv`). Judges run in `<checkout>/<manifest directory>`
    under `--checkouts`; with no checkout reachability is `unavailable`, never `not_reachable`.
  - Development or production comes from the alert's scope, overridden by `prod_scope=all` in the map for
    apps whose platform build installs and serves devDependencies, and by the existing image rule
    (`imagedeps`) where the app has a production Dockerfile.
  - Alerts whose locked version can't be read (an unpinned `requirements.txt`, a `pom.xml`) are graded
    without a judge and listed as "blind" instead of being dropped.
  - Output is a scan-shaped run directory with alert numbers, alert links and the pull request on each row,
    a funnel per repo, and `sweep.jsonl` in the shape `sweep.py` reads.
  - Pull-request actions are off by default: `--apply labels|comments|close-track` (repeatable) and
    `--dry-run`. One comment per pull request, edited in place; a pull request is closed only when everything
    it bumps is Track on an accepted `not_reachable`, never on exposure alone. `--apply` is refused when the
    token cannot push.
  - `ExposureMap.classify` now takes the repo (short or `owner/name`) and an optional manifest path.
- **Opus alone as split's second read (`claudebare`):** the same confined `claude -p` call given only the
  app and the advisory, with none of the harness's context. It settles nothing alone (Opus alone made 19 wrong
  `not_reachable` calls in 2,153 held-out rows at 0.7) and is asked only when split holds a `not_reachable`
  waiting for it. As the pair's second read it matched the harness `claude`: 954 / 0 against 948 / 0 on the
  five held-out sets, 409 / 1 against 408 / 2 on a fresh Python set (py9), at about half the cost per read
  (5.8c against 10.2c). Recommended: `cascade:jelly,workstation,split:workstation,claudebare,claude`. The
  harness `claude` after it sees the few split `not_reachable` rows `claudebare` won't confirm (py9: 412 / 1
  against 409 / 1 without it) and, on npm, where split settles alone and `claudebare` is never asked, the rows
  split left open (held-out npm: 146 / 2 against 42 / 1 with `claudebare` last). It runs Opus on every
  ecosystem (`SSVC_CLAUDEBARE_MODEL`); `SSVC_CLAUDE_MODEL` stays split's spec model.
- **`cargofeat` as split's second read on Cargo:** a crate that isn't compiled into the binary confirms
  split's `not_reachable` without a Claude call (rs2/rs3 replay: 48 rows, 0 wrong, ~14% of Cargo's Opus calls).
- **Template exposure note:** where an app renders template source that isn't a literal (stored user
  templates, custom links, export templates), the judges are told which library code those templates can
  call: the template engine itself, Django's built-in filters through django_jinja's defaults, or packages
  imported by the app's filter registrations. A grep of the app never sees those calls.
- **Spec carry-over (off by default, `SSVC_SPEC_CARRY=1`):** a trigger spec is reused for another version of
  the package when the code it depends on is byte-identical. Safe on the held-out sets (0 wrong) but it saved
  only 3-4% of spec cost there, since apps rarely pin the same versions.
- **Measured, not adopted:** Opus-written trigger specs (py9: pair 419 / 1 against 409 / 1, at about three
  times the spec cost), and Opus only where the Sonnet spec looks weak (no gain); the spec model stays Sonnet.
  Held-out npm: `shape` earns its place only under `--egress shape`.
- **Fixes:** `requirements-devel.txt` counts as dev; Claude's weekly usage limit ("resets Nov 15 at 6pm") is
  waited out rather than counted as a failed call.
- **Cascade:** in pair ecosystems (pip, Cargo, Maven, Composer, RubyGems) the second read is asked only
  when split holds a `not_reachable` waiting for it; elsewhere its answer cannot change the decision.
  Re-run from cache on three Rails apps: 0 decisions changed, Claude calls 349 -> 140
  (`SSVC_SKIP_IDLE_SECOND_READ=0` turns it off).
- **Fix commits:** a dependency bump counts only in the shipped package's own manifest, and `playground/`
  never ships (Vite's three false alarms). Held out on Hono: 23 of 23 security releases flagged.
- **Measured, not adopted:** Sonnet as the pair's second read made two wrong `not_reachable` calls on
  the held-out sets where Opus made none (docs/design.md); the second read stays Opus.
- **Talk:** the slides from the CSA UK Chapter AGM, 12 November 2026 (`docs/talks/`).
- **Dashboard Showcase tab:** curated highlights from a local `runs/showcase.json` (title, what
  it shows, links to runs or scan reports), and a reachability-tiers table: what each tier
  does, what it sends off the machine, its `not_reachable` status per ecosystem from
  `floors.toml`, and its newest measurement run.
- **Fix:** the dashboard funnel now counts a `not_reachable` hold appended after the model's
  rationale; stage runs had shown none.

## 0.3.0 (2026-11-11)

- **Vendor advisories before the databases:** each dependency's GitHub repository advisories
  that cover the locked version but aren't in OSV yet, badged "vendor advisory, not in OSV
  yet" and dropped once OSV lists them (npm, PyPI, RubyGems, crates.io, Packagist, Go, and
  Maven via the POM's `scm`). The advisory list is cursor-paginated and now read in full past
  100 advisories.
- **Fix commits before any advisory (`scan --patch-first`):** newer patch releases of direct
  production dependencies, read when their notes mention security or the package is on
  `SSVC_PATCH_WATCH`. Deterministic checks first; a sandboxed model reads the rest of the fix
  commits as untrusted input. Monorepo commits count unless they touch only sibling packages
  or files that never ship. Next.js 16 replay: 15 of 15 security releases flagged from the
  diff alone (development result); held out on Vite, 20 of 22, with 12 of 53 releases
  without an advisory flagged (README, "Earlier warning").
- **RubyGems:** `Gemfile.lock` to OSV advisories, the graph and verified gem source.
  Settles `not_reachable` only as the `split` + `claude` pair at split 0.95 (held-out rb4:
  202 right, 0 wrong). Two notes from the held-out misses: HTTP-client SSRF advisories are
  reachable when the app hands the client a user-supplied URL; production gems that bridge
  to REXML's tree parser are listed with their call sites.
- **pnpm and Yarn:** `pnpm-lock.yaml` (v6, v9) and `yarn.lock` (v1, Berry), bounded against
  hostile input.
- **Shareable report (`scan --report`):** one self-contained HTML page per scan, opening with
  the SSVC decision funnel; the dashboard serves any scan's report at `/report`.
- **Redaction:** credential-shaped strings are removed from judge output before it is stored
  or reported. Feed responses are size-capped.
- **Fixes:** a weekly usage limit is waited out like the five-hour one; pair-settled
  ecosystems skip the single-model connect guard, as they were measured (it had been
  turning measured answers unsure).
- **Cases:** eight Rails apps from the RubyGems sets and two Next.js apps (the patch-first
  demo), blind-labelled.
- **The doublestrain mark** in the README, reports and dashboard.
- **PHP (Composer):** `composer.lock` (every lock up to three directories deep) to OSV
  advisories, the dependency graph and `--no-dev` production split, and verified package
  source at the commit the lock pins (fetched from its git host, never installed; nothing
  runs `composer`). Composer settles `not_reachable` only as the `split` + `claude` pair, with
  split at 0.95 (held-out php4: 118 right, 0 wrong; README, Results).
- **Laravel HTTP client note:** for Guzzle advisories, the judges are told that Laravel's
  `Http::` client builds every Guzzle client with a cookie jar (cited from the installed
  framework's source), with the call sites in the app and its installed production packages.
- **Cases:** thirteen PHP apps (php1-php4; blind-labelled, disputed labels re-read 2 of 3).
- **Dashboard:** `doublestrain dashboard`, a live view of runs, each tier's funnel, scores
  against the current labels, and the model-call ledger (metadata only), on 127.0.0.1.
- **Cases:** four held-out JVM apps (Apache ActiveMQ, Guacamole, James, Metabase; 261 rows,
  blind-labelled, disputed labels re-read 2 of 3). The Maven pair: 131 right, 0 wrong, with
  the gadget rule (README, Results).

## 0.2.1 (2026-11-02)

- **Fix: Maven settled almost nothing in 0.2.0.** A guard downgraded split's `not_reachable`
  to `unsure` whenever the app loads any class by a computed name (`Class.forName`,
  `loadClass`, `ServiceLoader.load`), and nearly every JVM app does: on a held-out set of
  five JVM apps it caught 218 of ~230 split `not_reachable` answers, so the Maven pair
  rarely ran. The pair's measurements never met the guard (the ecosystem hold was checked
  first while they ran), so the numbers in the README stand; the code now matches them.
  The guard is skipped where split's `not_reachable` needs the code-reading `claude`
  judge to agree anyway (pip, Cargo, Maven) and stays for a single read. Cargo was
  unaffected (the guard has no Rust patterns); pip's guard only looked at files importing
  the package, so it caught fewer rows there.
- **JVM:** for deserialization-gadget advisories, the call-graph note lists the
  deserialization entry points the app reaches (Java serialization, RMI/JMX, JNDI,
  XMLDecoder, XStream, SnakeYAML, Hessian, Kryo, Jackson default typing) with the path,
  and any `ObjectInputFilter` or `resolveClass` allowlisting. Evidence for the judges;
  gadgets still never settle on Maven.
- **Endpoints:** `SSVC_<NAME>_HEADERS` sends extra request headers (JSON object).

## 0.2.0 (2026-10-29)

Python, Rust and JVM, each measured on blind-labelled real apps (see the README's Results).

- **Settling rules:** pip, Cargo and Maven settle `not_reachable` only as the `split` +
  `claude` pair (Opus by default for these ecosystems); every other tier stays held there.
  Maven uses split's `not_reachable` from 0.90 (a per-ecosystem floor,
  `not_reachable_by_ecosystem` in `floors.toml`), and on Maven a Java deserialization
  gadget (`readObject`/`readResolve`/`readExternal`) never settles.
- **Python:** what the app's Dockerfile installs counts as production, whatever the group,
  extra or requirements file is called (`imagedeps`); local projects it installs beside the
  app are app code (`approots`); notes on who imports and calls the vulnerable package.
- **Rust:** Cargo feature resolution over the manifests (`cargofeat`), so a locked crate the
  deployed binary never compiles is known as such; Dockerfile `cargo build` lines, including
  cross-build wrappers.
- **JVM:** the deployed classpath read from the release artifact (`jvmjars`; tarballs, zips,
  fat jars, wars), every jar identified by its Maven coordinates or a Maven Central sha1
  match; `doublestrain scan --artifact`; Central-verified `-sources.jar`s and published `.pom`
  edges for the judges; a bytecode call graph from the advisory's classes back to the app's
  code (`jvmcallers`).
- **Package names:** one rule per ecosystem for "is this the same package?" (`names`).
- **Cases:** Python, Rust and JVM apps, labelled blind with a re-review; four JVM cases
  are not published yet.

## 0.1.0 (2026-10-23)

First public release.

- SSVC Act / Attend / Track grading from CISA KEV, FIRST EPSS, exposure and a
  reachability fact; malicious package versions bypass reachability and grade Act.
- Lockfile scanning to OSV advisories for npm, pip, Cargo and Go (`doublestrain scan`).
- Reachability tiers, run as a cascade with per-model acceptance floors
  (`judges/floors.toml`): govulncheck (Go call graph), Jelly (npm modules, static),
  local/LAN OpenAI-compatible models, `split` (Claude reads only dependency source),
  `shape` (Claude also sees abstracted call shapes), `claude`, and the optional `jev`.
- Guards on `not_reachable`: disagreement escalation, a second read for weak models,
  the connect guard with checked evidence for "doesn't reach", the unmeasured-ecosystem
  hold, and an installed-copy note so models reason about the right copy.
- Egress modes (`any`, `shape`, `network`, `machine`) for where app source may go.
- Integrity-verified, never-executed dependency source (npm, Go modules, crates).
- Harness (`doublestrain run`, `score`, `compare`), labelled cases, usage ledger.

# Running it: backends, the Dependabot drain, feeds, the harness

See the [README](../README.md) for the overview.

## Before and during a run

- **Tier check:** `doublestrain scan` and `doublestrain run` probe every tier first and print which are
  down and where their questions will escalate. `--require-tiers` refuses to run if any
  tier is down.
- **Claude budget:** `--claude-budget USD` (scan default 5) stops claude calls once that
  much is spent. Anything left over stays unresolved, which grades like `reachable`. So a
  dead local tier can no longer quietly turn a free re-run into a claude bill.
  When the budget runs out mid-run the remaining rows are judged without claude.
  `doublestrain run` records `claude_spend` (with the count of calls not made) in
  `summary.json`, prints a `BUDGET:` footer on stderr and exits 4; `doublestrain scan` puts
  the same line at the top of its digest. Rerunning with a higher cap only asks for the
  missing answers.
- **Endpoint errors:** an endpoint tier retries a 429, a 5xx or a dropped connection with
  backoff, and the usage ledger records the `http_status`. A 402 (out of credit) or 401 (bad
  key) won't get better, so it stops the tier and the run: `doublestrain run` writes the
  rows judged so far, says why in `summary.json` and exits 3; `doublestrain scan` and
  `doublestrain drain` write no report and exit 3. Answers are cached, so rerunning the same
  command only asks what's missing.
- **Parallel rows:** `--workers N` (on `doublestrain run` and `doublestrain scan`) judges N rows at
  once; each row's cascade still runs in order, and results are written in input order.
  It pays off when an endpoint serves parallel requests (LM Studio: parallel slots with
  the unified KV cache off, and a context big enough for every slot: about 12-16k tokens
  each for split matches). `--claude-workers N` caps concurrent claude calls separately
  (the session limit is shared across the account). Rows that need the same spec,
  govulncheck scan, package or cached answer wait for the first one instead of repeating it.
- **Usage limit:** the claude.ai session limit is shared across the account. On a limit,
  `doublestrain run` sleeps until the reset time in the message (plus 2 minutes, at most 6 hours)
  and retries. `--no-wait-on-limit` (or `SSVC_CLAUDE_WAIT_ON_LIMIT=0`) leaves the row
  unresolved instead.
- **Usage ledger:** every model call (claude and endpoint) appends one line to
  `SSVC_ACCOUNTING_LOG` (default `~/.cache/ssvc-triage/accounting.jsonl`, mode 0600;
  `off` disables). A line is tagged with the tool, run, case, CVE, package and purpose
  (spec, shape, judge, match, defeat, triage), and records the model, outcome, cost,
  tokens (including cache reads), latency and claude's session id. No prompt or answer
  text is written. Cached answers make no call and aren't recorded.
  `doublestrain usage --since 24h --by tool,purpose,model` summarises it, and `doublestrain run` prints
  its own totals and keeps them in `summary.json`.

## Setting up the tiers

Every tier is optional. With none (`--judge null`), `doublestrain scan` still grades from
KEV, EPSS and exposure, and leaves reachability `unavailable` (graded like reachable).
The base install is `uv sync` (Python >= 3.11); network use is OSV, KEV and EPSS.

| Tier | Install | Ecosystems |
|---|---|---|
| `govulncheck` | A Go toolchain ([go.dev/dl](https://go.dev/dl/) or `brew install go`), then `GOBIN=~/.cache/ssvc-triage/gotools/bin go install golang.org/x/vuln/cmd/govulncheck@v1.9.0` | Go |
| `jelly` | Node >= 22, then `mkdir -p ~/.cache/ssvc-triage/jstools && cd ~/.cache/ssvc-triage/jstools && npm install --ignore-scripts @cs-au-dk/jelly@0.13.0`; run with `SSVC_PKGSRC=1` | npm |
| `local` / `<name>` | Any OpenAI-compatible `/v1/chat/completions` server that supports JSON-schema structured output (measured with LM Studio). The measured model is `qwen/qwen3.8-27b` at Q4; any other model gets its role's defaults, which means a second read before its `not_reachable` counts | all |
| `split`, `shape`, `claude` | [Claude Code](https://docs.anthropic.com/en/docs/claude-code) installed and logged in (`claude` on PATH); `SSVC_PKGSRC=1` for dependency source. Spend is capped per run by `--claude-budget` (default $5) | npm, Go, Cargo, pip, Maven, Composer (`shape`: npm) |
| `jev` | Optional hosted classifier: a TypeSafe API key | all |

Cascades that make sense, by what you have. `workstation` stands for any endpoint you
name: `SSVC_WORKSTATION_BASE_URL=http://<host>:1234/v1` defines it (`local` is
built in, at `http://localhost:1234/v1`).

```sh
# no models: static analysis only. Jelly's not_reachable needs a second read, so on its
# own it settles nothing (it still reports what is never loaded); govulncheck settles Go
--judge cascade:govulncheck,jelly
# a local model, nothing leaves your network except package names
--judge cascade:govulncheck,jelly,workstation --egress network
# Claude Code only
--judge cascade:govulncheck,jelly,claude
# the measured setup (README "Results"): local model first, claude on what it can't settle,
# app source leaving only as abstracted call shapes
--judge cascade:govulncheck,jelly,workstation,split:workstation,shape --egress shape
# the pair with no local endpoint: claude -p writes the spec and matches it to the app, Opus
# alone is the second read. App code goes to Anthropic, so --egress any only
--judge cascade:govulncheck,jelly,split:claude,claudebare,claude
```

`split:claude` (or `SSVC_SPLIT_MATCHER=claude`, which makes a bare `split` use it) replaces
split's endpoint matcher with `claude -p`, confined as `claudebare` is: read-only tools,
`--restricted`, the app checkout as its working directory. It gets the same grep pre-pass,
trigger spec and JSON schema as the endpoint matcher; the spec step is unchanged.
`SSVC_SPLIT_MATCHER_MODEL` is `sonnet` (the default) or `opus`. Its `not_reachable` needs a
second read in every ecosystem (both matcher models are measured only as that pair,
`docs/design.md`), so put `claudebare` after it. With `SSVC_SPLIT_MATCHER_MODEL=opus` the matcher and the `claudebare`
second read are the same model, and the tier check says so. It is refused under
`--egress shape`, `network` and `machine`. Match calls are in the usage ledger with purpose
`match` and the model (`doublestrain usage --by purpose,model`); the match cost 9c to
13c a row on Sonnet and 19c to 27c on Opus across the measured sets, and several times that
on large Java apps. With the Sonnet matcher the pair holds from 0.90 on cargo and maven
(0.57 and 0.27 of the not-reachable rows settled on the confirmation sets, none wrong); pypi is at 0.95 after repeat runs produced wrong calls at 0.90, and settles under 0.10 there (the Qwen-matcher
pair settles about 0.58); the Opus matcher stays at 0.95 and settles far less
(`docs/design.md`). Sonnet is the default and the better choice.

A tier that is down or missing is reported before the run and its questions go to the
next tier (`--require-tiers` refuses to run instead).

## Dependabot alerts across an organisation (`doublestrain drain`)

`doublestrain scan` grades one checkout from its lockfile. `doublestrain drain` (also
`ssvc-drain`) starts from GitHub instead: the open Dependabot alerts of an organisation or of
named repositories, and the open Dependabot pull requests that fix them.

```sh
export SSVC_GITHUB_TOKEN=...        # or GITHUB_TOKEN, or ~/.keys/github.token
uv run doublestrain drain --org your-org --exposure-map exposure.tsv                  # no judges: exposure and KEV/EPSS
uv run doublestrain drain --org your-org --checkouts ~/src --exposure-map exposure.tsv \
    --judge cascade:jelly,workstation,split:workstation,claudebare,claude
uv run doublestrain drain --repo your-org/shop --repo your-org/billing --checkouts ~/src
```

**Access.** Reading is all it needs: `GET /orgs/{org}/dependabot/alerts?state=open` (or
`/repos/{owner}/{repo}/dependabot/alerts` per `--repo`), each repo's open pull requests, and
manifest files. The security manager role can read alerts and cannot push or comment, and that
is enough; so is a fine-grained token with "Dependabot alerts: read", "Pull requests: read" and
"Contents: read". If the alerts aren't visible the run stops and says so.

**Records.** An alert names a manifest and a package, not the locked version. The version is
read from the lockfile beside that manifest: in the local clone when `--checkouts DIR` has one
(`DIR/<repo name>`), otherwise from the manifest files fetched through the API as text
(`--no-fetch-manifests` turns that off). Nothing is installed or built. There is one record
per repo, manifest path, package and locked version, carrying every alert on it and all their
GHSA and CVE ids. GitHub's ecosystem names (`npm`, `pip`, `go`, `rust`, `composer`,
`rubygems`, `maven`) are mapped onto the lock readers', and packages are matched by each
ecosystem's naming rule (`names.py`). OSV adds what the alert lacks: affected functions, every
fix version, malware markers.

Each advisory on a record is judged on its own question. The package version is
`not_reachable` only when every one of them settled that way; one accepted `reachable` makes
it reachable; anything else leaves it open. The floors, the second reads and the holds are
the scan's.

**Blind alerts.** Where no locked version can be read (an unpinned `requirements.txt`, a
`pom.xml`, an ecosystem with no reader, a locked version outside the alert's range), the alert
is still graded, on exposure and KEV/EPSS with reachability `unavailable`, and listed under
"Blind" with the reason. For a JVM app, scan the release artifact (`scan --artifact`).

**Pull requests.** An open pull request by `dependabot[bot]` is linked to a record when its
ecosystem (from the branch, `dependabot/<ecosystem>/...`), a package named in its title or
body, and its directory (the branch's `<dir>/<package>-<version>`, or the title's `in /dir`)
match the alert's. A grouped pull request that names no directory is linked only when one
directory in the repo holds that package. A record has `pr` when one is open and its alert
numbers either way.

**Monorepos and the exposure map.** The alert's manifest path decides the app.
`--exposure-map PATH` is a TSV or TOML file whose keys are `repo` (or `owner/repo`) or
`repo:subdir`. The longest subdir that is a directory prefix of the manifest path wins, then
the bare repo:

```
# key<TAB>exposure class<TAB>optional prod_scope
shop:apps/web	public-internet
shop:apps/docs	public-internet	prod_scope=all
billing	mesh-only
```

```toml
billing = "mesh-only"
"shop:apps/web" = "public-internet"
"shop:apps/docs" = { exposure = "public-internet", prod_scope = "all" }
```

Every alert whose repo or subdir the map doesn't cover is graded as exposure `unknown` and
reported, grouped by key, in the digest, in `summary.json` (`drain.map_misses`) and in
`map-misses.tsv`, which is ready to fill in and append to the map. Judges run in
`<checkout>/<manifest directory>`. With no checkout no judge runs: reachability is
`unavailable`, never `not_reachable`.

**Development or production.** The alert's `dependency.scope` says. Two things override it.
An app whose platform build installs devDependencies and serves them (a native Node build on
a PaaS with no Dockerfile, such as a docs site built with vocs or waku) is marked
`prod_scope=all` in the map, and its development alerts count as production. Where the app's
directory has a production Dockerfile, the lock readers' image rule (`imagedeps`) decides
instead, and the map's `prod_scope` is not consulted. The row's `dev_source` says which one
applied (`alert`, `exposure-map` or `image`). `--prod-only` drops development records and
counts them.

**Output.** `runs/drain-<ts>-<name>/` holds what a scan writes (`results.jsonl`,
`digest.txt`, `summary.json`, `report.html`), each row with `repo`, `manifest_path`, `alerts`,
`alert_urls`, `pr_number` and `pr_url`, plus a per-repo funnel: alerts, package versions,
blind, not in the map, judged, reachable, not reachable, open, pull requests linked, and
Act / Attend / Track. `sweep.jsonl` holds the records in the sweep shape `sweep.py` reads.

**Acting on pull requests.** Nothing is changed unless `--apply` asks, once per action:

| `--apply` | What it does |
|---|---|
| `labels` | Sets `ssvc:act`, `ssvc:attend` or `ssvc:track` (the most urgent decision among the pull request's records) and removes the other two. |
| `comments` | One comment per pull request with the decision, the reason and the reachability evidence (source, confidence, the judge's rationale and call sites, redacted). It is found again by a hidden marker and edited in place; an unchanged comment isn't rewritten. |
| `close-track` | Closes a pull request only when every package it bumps is Track because a `not_reachable` was accepted. Track on exposure alone is never closed, nor is a pull request that also bumps something with no record. |

`--dry-run` prints each change and makes none (alone, it previews all three), and
`actions.jsonl` records what was done or would be. `--apply` is refused before any judge runs,
with a message naming the repos, if the token has no push permission on a repository whose
pull requests it would change. Closing a Dependabot pull request tells Dependabot to stop
proposing that version, so use `close-track` with that in mind.

## Backends

| Judge | Needs |
|---|---|
| `jev` | `TYPESAFE_API_KEY`, or a key file at `TYPESAFE_API_KEY_FILE` (default `~/.keys/jev.key`). Note: with the key file present and `TYPESAFE_BASE_URL` unset, calls go to the **hosted** Jev API. Its answers differ from the local student's, and the cache keeps the two apart. [Jevstiller](https://github.com/tomerglick57/Jevstiller) (Apache-2.0; distils the repeated Jev task into a local model) is optional: `TYPESAFE_BASE_URL=http://localhost:8080` routes calls through the local proxy and student; without it, calls go to the hosted API. |
| `local` / `<name>` | `SSVC_LOCAL_BASE_URL` (default `http://localhost:1234/v1`), `SSVC_LOCAL_MODEL` (default: the server's first listed model), optional `SSVC_LOCAL_API_KEY`, `SSVC_LOCAL_TIMEOUT` (default 180), `SSVC_LOCAL_CONTEXT_CHARS` (default 24000). |
| `shape` | `claude`, pkgsrc (specs shared with `split`). `SSVC_SHAPE_STRINGS=none` redacts all string literals. |
| `govulncheck` | `go` on PATH and the govulncheck binary at `SSVC_GOVULNCHECK_BIN` (default `~/.cache/ssvc-triage/gotools/bin/govulncheck`). `SSVC_GOVULNCHECK_PLATFORMS` (default `linux/amd64`), `SSVC_GO_MODCACHE` (default `~/.cache/ssvc-triage/gomod`), `SSVC_GOVULNCHECK_TIMEOUT` (default 900). Sandboxed: `GOTOOLCHAIN=local`, `CGO_ENABLED=0`, `-mod=readonly`, a throwaway HOME. |
| `jelly` | npm only. Node >= 22 and Jelly 0.13 under `SSVC_JELLY_HOME` (default `~/.cache/ssvc-triage/jstools`: `npm install --ignore-scripts @cs-au-dk/jelly` there), `SSVC_PKGSRC=1`. `SSVC_JELLY_HEAP_MB` (default 8192), `SSVC_JELLY_TIMEOUT` (default 1200), `SSVC_JELLY_WORK` (analysis copies, removed after each run). |
| `split` / `split:<endpoint>` | `claude` (for specs, with pkgsrc) plus the matcher endpoint (default `local`). `SSVC_SPEC_CACHE` moves the spec cache. |
| `claude` | `claude` on PATH, logged in. `SSVC_CLAUDE_MODEL` (default `sonnet`), `SSVC_CLAUDE_TIMEOUT` (default 300), `SSVC_PKGSRC=1` to add dependency source. |

`SSVC_CRYPTOALG_NOTES=0` turns off the notes added to advisories about an algorithm, curve or key type (`docs/design.md`); they are on by default for every tier.

## Exploit signals

`--enrich` on `doublestrain run` and `doublestrain scan` picks the source:

| Mode | Source |
|---|---|
| `fixture` (default) | The cases' `enrichment` blocks, or `SSVC_ENRICH_MAP` for the runner. Offline and reproducible. |
| `live` | CISA KEV catalogue + FIRST EPSS, refreshed when older than `SSVC_FEED_MAX_AGE_H` (default 24). |
| `cache-only` | The feed cache only, with no network calls. Anything missing is unknown. |

- The cache lives in `SSVC_FEED_CACHE` (default `~/.cache/ssvc-triage/feeds`).
- EPSS requests are batched, and CVEs with no score are cached as **unknown** (`epss: null`), never 0.
- A failed refresh falls back to the stale cache, and the run's `summary.json` records the catalogue version, score dates and freshness.
- Only CVE IDs are sent to the feeds.

## Harness

```sh
uv run doublestrain run --judge null                 # baseline: no reachability for non-Go
uv run doublestrain run --judge jev
uv run doublestrain run --judge claude
uv run doublestrain run --judge local
uv run doublestrain run --judge cascade              # == cascade:jev,claude
uv run doublestrain run --judge cascade:jev,local,claude
uv run doublestrain run --judge cascade --enrich live  # real KEV/EPSS instead of fixture values
uv run doublestrain run --judge cascade --case npm-js-yaml-config-driven --no-cache
uv run doublestrain compare runs/<A> runs/<B>
uv run doublestrain score runs/<A>
```

Each run writes `runs/<ts>-<judge>/results.jsonl`, `summary.json` and `digest.txt`.
Decisions are scored against an **oracle**: the same tree graded with the labelled
reachability. The headline metric is **FALSE NOT-REACHABLE**. Next to it the summary
reports coverage, accuracy on resolved candidates, escalation rate, latency and cost.

A case is `cases/<id>/case.json` plus the app checkout:

```json
{"id": "...", "repo": "repo", "exposure": "public-internet",
 "enrichment": {"CVE-...": {"kev": false, "epss": 0.2}},
 "candidates": [{"kind": "keep", "pr": "local/<id>#1",
   "facts": {"package": "...", "ecosystem": "npm", "advisories": [["CVE-..."], ["<pkg>"]],
             "vuln_symbols": ["..."], "advisory_summary": "...", "import_name": "..."},
   "expect": {"reachability": "reachable|not_reachable", "note": "..."}}]}
```

The enrichment values in the shipped cases are **fixture signals**, not live KEV/EPSS data.

Shipped cases:
- 11 small fixture apps (`npm-*`, `pypi-*`).
- `vlb-1kQQfmmd`: `@cypress/request` 2.88.11 from vuln-bench, with six real dependency advisories (form-data, qs, uuid) taken from the 2026-10-05 scanner runs. Because it is a library, "reachable" means the library's own code exercises the vulnerable path under default options.

## Tests

`uv run python -m pytest -q` runs fully offline, using a fake Jev server and a fake `claude` binary.

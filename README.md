# o90

o90 audits Cloudflare Workers and SQLite projects before shipping. It compares
the checkout with Git, Wrangler declarations, and query plans from a fresh
in-memory schema. With `--live`, it also compares local evidence with Worker
deployment metadata and secret names.

## Run

```sh
bunx o90 . --fast
npx o90 . --fast
bunx o90 . --fast --live --json --no-html
bunx o90 ../another-repo --provider codex --report-dir ./audit-output
```

The package uses Node.js 22.13 or later. To use Bun's built-in SQLite directly,
run `bunx --bun o90`. Git is optional for local checks and required for
migration history and deletion checks. `--live` uses Wrangler on your PATH
and its existing session, with a five-second timeout per call.

| Flag | Behavior |
| --- | --- |
| `--fast` | Run the deterministic checks without an LLM. |
| `--live` | Request Wrangler deployment timestamps and secret names. |
| `--provider auto\|codex\|claude\|none` | Select the optional verifier. Auto uses recent Git co-author trailers to prefer a different provider. |
| `--base <ref>` | Set the Git comparison base. Defaults to the first available of `origin/main`, `main`, or `HEAD~1`. Diverged branches are compared from their merge base. |
| `--json` | Write structured findings and coverage notes to stdout. |
| `--html [path]` | Write a standalone light/dark report. The default is `<target>/.o90/report.html`. Relative explicit paths resolve from the current directory. |
| `--no-html` | Suppress HTML generation. |
| `--report-dir <dir>` | Write `report.html` under the given directory. Use an external directory to keep the target checkout untouched. |
| `--fail-on p0\|p1\|p2\|never` | Exit 1 at or above the threshold. Defaults to `p0`. Exit 2 means the audit could not run. |

## What it checks

- **Cloudflare.** Plaintext credentials in vars, non-production resources that
  share production bindings, undeclared Worker environment references,
  fail-open bearer checks, every-minute cron schedules, and stale deployments.
- **SQLite and D1.** Edited historical migrations, fractional values admitted by
  integer-affinity range checks, dynamically assembled inserts that can exceed
  D1's bind limit, and filtered table scans or date transformations that prevent
  ordinary index lookups.
- **Tests.** Mocked storage or Worker runtime seams without integration coverage,
  ambient clocks or RNGs in simulation paths, and large deletions of tests,
  routes, or exported symbols.
- **Worker runtime.** Swallowed Durable Object storage errors and outbound HTTP
  calls without deadlines.

Static checks use conventional file locations and a bounded set of recognizable
source patterns. Undeclared bindings are evidence about the checkout and any
available Wrangler secret names. The query planner replays supported schema
statements and estimates access paths without production data.

The optional verifier sends a bounded, redacted snapshot and selected source
or diff excerpts through your existing Codex or Claude session. It runs the
CLI in an isolated scratch directory with tools disabled. Its reports need a
source location, a concrete failure, and a source inspection command. Use
`--fast` or `--provider none` to keep source analysis entirely local.

## Develop

```sh
bun install
bun run typecheck
bun test
bun run build
bun dist/cli.js . --fast --no-html
```

MIT licensed. Bundled dependencies are listed in
[THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).

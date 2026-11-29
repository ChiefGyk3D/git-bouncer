# `--json` output

`bouncer scan <repo> --json` and `bouncer clone <repo> --json` print one JSON object on one line to stdout (progress and notes go to stderr). The same envelope is printed on every path that prints JSON: turned away by the ID check, a sandbox that could not run, and a normal verdict. (`--dry-run` prints a plan, not a result.) The contract is pinned by `test/json-contract.test.js`.

## Fields

| Field | Type | Meaning |
|---|---|---|
| `schema` | number | Version of this output. Currently `1`. Changes only when a field is removed or changes meaning. |
| `outcome` | string | `pass`, `warn`, `fail`, `incomplete` or `error` (below). |
| `verdict` | string | `pass`, `warn`, `fail` or `incomplete`. The older field, kept as it was. |
| `reason_codes` | string[] | Why the result is incomplete or errored, as stable codes (below). May be empty. |
| `target` | string | The repo as displayed (sanitized). |
| `commit` | string or null | The scanned commit (40 hex characters), from the sandbox report. |
| `tree` | string or null | That commit's tree id (40 hex characters), from the sandbox report. |
| `scanner_version` | string or null | The scanner version: the report's, or git-bouncer's own version when the report carries only the placeholder `0.0.0`. `null` when there is no report. |
| `stage` | string | Only on early exits: `id-check` or `sandbox`. |
| `error` | string | Only on `stage: "sandbox"`: what went wrong (sanitized). |
| `counts` | object | Findings per severity (normal verdict only). |
| `problems` | string[] | What was wrong with the sandbox report (normal verdict only). |
| `findings` | object[] | The findings (all paths). |

`commit`, `tree` and `scanner_version` are `null` when the scan never produced a report, and a value that is not a plain 40-hex id or version string is printed as `null`.

## Outcome and exit codes

Exit codes are unchanged.

| Exit | `outcome` | Meaning |
|---|---|---|
| 0 | `pass` | Let in. |
| 1 | `fail` | Turned away. |
| 2 | `incomplete` | The scan ran, but some checks did not finish (or the repo is .NET, which is never called safe). Not a clean result. |
| 2 | `error` | The tool could not look: the sandbox failed to run, or sent no usable report. |
| 3 | `warn` | Warnings a person should read. |

Exit 2 covers both `incomplete` and `error`; use `outcome` to tell them apart. `outcome` is `error` only when the verdict would otherwise be `incomplete`: a repo that fails on real findings stays `fail`.

## `reason_codes`

Fixed strings written by git-bouncer. Nothing from the scanned repo is ever copied into them: a code is printed only if it is on the allowlist (`REASON_CODES` in `src/json-result.js`). Codes are sorted and unique.

- `ID-CHECK-FAILED`: the ID check turned the repo away, or could not run to the end.
- `SANDBOX-ERROR`: the sandbox could not run, or produced no usable report.
- The coverage-gap finding ids that are present in the result: `SCAN-INCOMPLETE` (the report was missing, malformed or partial), `SCAN-TRUNCATED`, `SCAN-UNREADABLE`, `AUTORUN-SCAN-INCOMPLETE`, `DEP-INSTALL-FAILED`, `DEP-INSTALL-SKIPPED`, `DEP-OSV-UNAVAILABLE`, `DEP-OSV-PARTIAL`, `DEP-NUGET-UNRESOLVED`, `DEP-NUGET-MISSING`, `DEP-NUGET-INCOMPLETE`, `ID-API-UNAVAILABLE`, `SNYK-UNAVAILABLE`, `DOTNET-BUILD-UNVERIFIED`, and the others in `COVERAGE_GAPS` (`sandbox/scanner/findings.js`).

Findings that make a repo `fail` or `warn` are in `findings`, not in `reason_codes`.

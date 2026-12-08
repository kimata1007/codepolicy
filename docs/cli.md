# Command line interface

CodePolicy analyzes Go projects, TypeScript projects with a `tsconfig.json`, and repositories that contain both. Mixed repositories are analyzed by both front ends and merged into one validated System Model before policy evaluation.
TypeScript analysis requires Node.js 24 or 26 LTS and a locally available
TypeScript 6.0.x compiler API (in the project or through `NODE_PATH`). The analyzer
records selected HTTP, database, cache, filesystem, process, logging, and tracing
operations when their library symbols resolve; dynamic SQL and unknown libraries
remain partial coverage and can produce `UNKNOWN`. CodePolicy
does not run repository code or package scripts, download project dependencies,
or load modules through the network.

When a repository contains both `go.mod`/`go.work` and one or more `tsconfig.json`
files, the model lists both languages. Facts and coverage are merged by feature;
if either language has unresolved or unsupported coverage, the merged feature is
partial so policies can return `UNKNOWN`. Cross-language symbol references are
not linked yet.

## Build and install

Build both executables and place them in the same directory, or make the
worker executable available on `PATH`:

```sh
go build -o bin/codepolicy ./cmd/codepolicy
go build -o bin/codepolicy-eval-worker ./cmd/codepolicy-eval-worker
```

## Analyze source

```sh
codepolicy analyze --output system.json .
codepolicy analyze --classifications classifications.json --output system.json .
```

The output is a validated, deterministic System Model JSON document. Use
`--output -` to write it to standard output. Classification files use the
versioned JSON contract documented in `classification.md`.

For TypeScript, the compiler API parses each project selected by discovered
`tsconfig.json` files. Declarations, type strings, source locations, and static
import/export dependencies are included. Directly resolved calls and
constructors, statement-level branches/loops/returns, and identifier flows
through direct calls are represented in the System Model. Type errors,
unresolved calls/modules, and unsupported control-flow constructs reduce the
matching coverage. Data-flow coverage is partial because aliases, heap/property
state, implicit flows, and path-sensitive conditions are not modeled.
Framework-specific operations remain outside this analyzer stage and are
reported as unsupported.

## Evaluate policies

```sh
codepolicy test --policy-dir ./policies .
codepolicy test --model system.json --policy-dir ./policies --format json
codepolicy test --policy-dir ./policies --policy-id SEC-01 --format json .
```

Each policy directory entry is a paired YAML manifest and Rego module sharing
the same basename. Policies run in separate worker processes. The default
worker memory ceiling is 512 MiB and the default evaluation deadline is five
seconds per policy. Adjust these values with `--memory-limit` (bytes, from 128
MiB to 2 GiB) and `--timeout` (up to 30 seconds). Pass `--worker` when the
worker executable is not beside `codepolicy` or on `PATH`.

The text report shows policy status, findings, source locations, and analysis
diagnostic locations. JSON reports omit evidence attributes and diagnostic
messages so the reporter does not echo arbitrary model values.

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | All selected policies passed, or `UNKNOWN` was explicitly allowed |
| 1 | At least one policy failed |
| 2 | A CLI, model, manifest, worker, or evaluator error occurred |
| 3 | At least one policy is `UNKNOWN` and none failed or errored |

When results contain multiple statuses, errors take precedence over failures,
failures over unknown results, and unknown results over passes. `UNKNOWN`
fails by default. `--allow-unknown` changes only the exit code; the report
continues to show the `UNKNOWN` results.

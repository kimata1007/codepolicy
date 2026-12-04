# Command line interface

CodePolicy currently analyzes Go source. It does not run the repository,
download project dependencies, or load modules through the network.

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

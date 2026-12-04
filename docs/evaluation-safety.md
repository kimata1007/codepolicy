# Evaluation safety limits

The embedded Policy Evaluator accepts only Rego modules up to 1 MiB and a
serialized System Model up to 64 MiB by default. A policy may return at most
10,000 violation findings and 10,000 unknown findings. `EvaluateWithLimits`
allows callers to lower the input and evaluation-time budgets; evaluation time
cannot exceed 30 seconds, and the default is 5 seconds. A shorter caller context
deadline takes precedence.

Evaluation disables network, runtime-inspection, clock, random, and external
JSON Schema resolution built-ins. OPA's `allow_net` capability is also set to
an empty host list. Policies cannot fetch remote or local schemas through the
JSON Schema built-ins. The Go repository loader applies the filesystem-entry
limit during module discovery as well as source scanning, rejects symlinked
module configuration files, and does not run project commands or download
dependencies. OPA compilation and evaluation errors are reduced to policy ID
and error class; raw policy source and model values are not copied into the
error result.

The optional `EvaluateIsolated` API starts one `codepolicy-eval-worker` process
per policy. Its default memory budget is 512 MiB, configurable from 128 MiB
through 2 GiB. Linux workers and other supported Unix workers apply and verify
`RLIMIT_DATA` before Go runtime startup. macOS applies a fixed 2 GiB soft data
segment ceiling before startup because lowering the inherited hard data limit
is not supported consistently; the configured budget is additionally enforced
as a Go runtime managed-heap target set to 75% of that budget. Windows workers
use a Job Object process memory limit and the same runtime target. The runtime
limit is a managed-heap target; `RLIMIT_DATA` limits the process data segment,
while the Windows Job Object limits process memory. If a required platform
limit cannot be applied, the worker exits and evaluation returns ERROR. The
parent bounds request and response sizes, kills the worker when the evaluation
deadline expires, discards worker stderr, and returns sanitized errors.

The worker is an explicit API at this stage; the CLI integration belongs to
I16. I15 remains in progress until remaining dependency-access controls are
implemented and the worker is integrated into the user-facing execution path.

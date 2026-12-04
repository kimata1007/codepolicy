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

OPA currently runs in the CodePolicy process. These input and time limits do
not provide a hard per-policy memory quota. A memory-isolated worker process is
still required before the CLI can safely evaluate policies supplied by
untrusted parties. I15 remains in progress until worker isolation and the
remaining dependency-access controls are implemented.

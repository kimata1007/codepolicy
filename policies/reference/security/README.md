# Security reference policies

This directory contains the security reference policies from I18 as they are implemented.

| ID | Rule |
| --- | --- |
| SEC-01 | API routes whose handlers are classified as authentication-required must call a classified authentication function. |
| SEC-02 | Data updates in classified protected functions must follow an authorization call. |
| SEC-03 | A protected function must authorize before its direct call to a function that performs a data update. |
| SEC-04 | An administrator operation must have a dominating check classified for its declared permission. |
| SEC-05 | Classified external input that reaches a database update must pass through a dominating fail-closed validator. |
| SEC-10 | Classified untrusted input must not flow directly into an OS command argument. |
| SEC-11 | Tenant-scoped database access must follow a check of the same direct tenant parameter. |

Classify protected handler functions with `authentication_required: "true"`
and authentication functions with `security_role: "authentication"`. Exact
routes and direct calls can be evaluated. Missing or incomplete call evidence
produces UNKNOWN.

`classifications.example.json` shows the expected declarations. The Go source
tests cover PASS, FAIL, and UNKNOWN outcomes for the implemented policies.
SEC-04 classifies a privileged handler with `admin_operation: "true"` and a
`required_permission`, then classifies the permission check with
`security_role: "administrator_authorization"` and the matching `permission`.
The check must dominate each database write in the handler. An unclassified or
mismatched earlier check produces UNKNOWN; incomplete call, semantic-operation,
or control-flow coverage also produces UNKNOWN.

For SEC-05, classify an input handler with `external_input_required: "true"`.
Classify validator functions with `security_role: "input_validation"` and
`validation_behavior: "fail_closed"`. The analyzer must show that the same
handler parameter reaches both the validator parameter and a database write,
and the validator call must dominate that write. Unresolved source-to-sink flow
is UNKNOWN. This release slice supports direct handler-local database writes;
writers reached through an intermediate function remain outside its proven
range.

SEC-02 requires
functions that protect data updates to use `authorization_required: "true"`;
authorization functions use `security_role: "authorization"`. A preceding call
whose purpose is unclassified, or incomplete call or operation evidence,
produces UNKNOWN. When the authorization function returns an `error`, the error
branch must return before the update and the nil branch must reach the update;
an unchecked result produces UNKNOWN. TypeScript source evaluation proves PASS when a classified synchronous `void` call or an awaited `Promise<void>` authorization call dominates the update in the modeled control-flow graph. A control-flow path that reaches the update without the authorization call is reported as FAIL when control-flow coverage is complete. If the path cannot be resolved, the result remains UNKNOWN. TypeScript does not yet prove error-returning authorization result guards; those cases remain UNKNOWN.

SEC-03 follows direct caller-to-writer paths across files. A writer reached through multiple unclassified call levels is UNKNOWN until the interprocedural path can be proven. Both Go and TypeScript source fixtures cover authorized, bypass, and unclassified-check cases.


For SEC-10, classify a function with `untrusted_input: "true"`. A direct
parameter-to-command argument flow is FAIL. If the source reaches a command
through an alias or transformation that is not proven by the current data-flow
model, the result is UNKNOWN. Go supports `os/exec.Command` and
`CommandContext`; TypeScript support covers resolved `node:child_process`
and `child_process` calls. The analysis does not establish shell escaping or
command safety for arbitrary library wrappers.


For SEC-11, classify data-access functions with `tenant_scope_required: "true"`
and validator functions with `security_role: "tenant_validation"`. The same
direct parameter must flow to the validator and the database operation. A
missing check is FAIL; an unclassified check, unresolved flow, or incomplete
call graph is UNKNOWN. Supported Go and TypeScript database operation catalogs
are documented in `docs/classification.md`.

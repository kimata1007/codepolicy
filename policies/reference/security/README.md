# Security reference policies

This directory contains the security reference policies from I18 as they are implemented.

| ID | Rule |
| --- | --- |
| SEC-01 | API routes whose handlers are classified as authentication-required must call a classified authentication function. |
| SEC-02 | Data updates in classified protected functions must follow an authorization call. |
| SEC-03 | A protected function must authorize before its direct call to a function that performs a data update. |
| SEC-04 | An administrator operation must have a dominating check classified for its declared permission. |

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

SEC-02 requires
functions that protect data updates to use `authorization_required: "true"`;
authorization functions use `security_role: "authorization"`. A preceding call
whose purpose is unclassified, or incomplete call or operation evidence,
produces UNKNOWN. When the authorization function returns an `error`, the error
branch must return before the update and the nil branch must reach the update;
an unchecked result produces UNKNOWN. TypeScript source evaluation proves PASS when a classified synchronous `void` call or an awaited `Promise<void>` authorization call dominates the update in the modeled control-flow graph. A control-flow path that reaches the update without the authorization call is reported as FAIL when control-flow coverage is complete. If the path cannot be resolved, the result remains UNKNOWN. TypeScript does not yet prove error-returning authorization result guards; those cases remain UNKNOWN.

SEC-03 follows direct caller-to-writer paths across files. A writer reached through multiple unclassified call levels is UNKNOWN until the interprocedural path can be proven. Both Go and TypeScript source fixtures cover authorized, bypass, and unclassified-check cases.

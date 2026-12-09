# Reliability reference policies

`REL-01` requires every modeled external HTTP request to have a positive,
statically verified timeout. Go coverage links `context.WithTimeout` through
`http.NewRequestWithContext` and `http.Client.Do`; TypeScript coverage supports
`fetch` with an inline or local-variable `AbortSignal.timeout` signal. Requests
without a timeout or with a zero/negative timeout fail. Dynamic timeout values,
unsupported request clients, and unmodeled propagation produce UNKNOWN. Go
`http.Client.Timeout` configuration is not currently propagated to request
sites and therefore remains UNKNOWN when the client configuration is not
otherwise known.

This policy checks statically recognized source patterns. It does not prove
that a timeout is respected by remote services or by libraries outside the
supported analyzer catalog.

`REL-02` requires positive timeouts for database reads, writes, and unresolved
database queries. The Go analyzer recognizes `database/sql` and sqlx context
methods when the context is a statically known `context.WithTimeout`; plain
methods without context fail, while caller-supplied or dynamic contexts remain
UNKNOWN. The TypeScript analyzer recognizes numeric `query_timeout`,
`statement_timeout`, or `timeout` options on supported database query calls.
Unsupported clients and dynamic option objects remain UNKNOWN.

`REL-03` requires a cancellation source on modeled outbound requests, database
operations, and process executions. Go recognizes incoming `context.Context`
parameters, supported context derivations, `net/http` request construction and
execution, context-aware `database/sql`/sqlx methods, and `exec.CommandContext`.
TypeScript recognizes a typed `AbortSignal` or `AbortSignal.timeout(...)` on
supported HTTP request options and database query options. Contextless calls
fail; unresolved sources and dynamic options are UNKNOWN. This is a bounded
source-to-call analysis: context values returned by arbitrary helpers and
cross-function aliases remain UNKNOWN.

`REL-04` requires a retry boundary for HTTP requests explicitly classified with
`retry_required: "true"`. Go recognizes direct request calls inside callbacks
passed to `retry-go` (`Do`/`DoWithData`), `cenkalti/backoff` v4 (`Retry`/
`RetryNotify`), or `cenkalti/backoff` v5 (`Retry`). TypeScript recognizes direct request calls inside callbacks
passed to `p-retry` or `async-retry`. A request outside a supported callback
fails; an unresolved callback or request produces UNKNOWN. The policy does not
infer which hosts or operations require retry: repository owners select those
request operation nodes through project classifications. This slice verifies
the static retry boundary, not retry counts, backoff configuration, or runtime
success behavior.

`REL-06` prohibits recognized retry boundaries without a finite limit. Go
`retry-go` checks `Attempts(0)` and `UntilSucceeded()` as unbounded, positive
literal attempt counts as bounded, and dynamic counts as UNKNOWN. TypeScript
`p-retry` checks literal `Infinity` or `Number.POSITIVE_INFINITY` as unbounded;
`async-retry` defaults to unbounded unless a finite literal `retries` option is
provided. Dynamic options and supported `backoff` boundaries whose elapsed-time
limit cannot be resolved are UNKNOWN. Go also checks calls returning `error`,
and TypeScript checks Promise-returning calls, in loops with an error retry
branch. Literal finite `for` bounds pass, unconditional loops that repeat after
an error fail, and dynamic bounds are UNKNOWN. The loop association is based
on the direct source call; indirect helper behavior and unsupported loop shapes
remain unresolved.

`REL-05` requires a circuit breaker for HTTP requests explicitly classified
with `circuit_breaker_required: "true"`. Go recognizes direct request calls
inside `github.com/sony/gobreaker` `CircuitBreaker.Execute` callbacks. TypeScript
recognizes direct request calls inside a Cockatiel `CircuitBreakerPolicy.execute`
callback. A request outside a supported breaker callback fails; unresolved
callbacks or requests produce UNKNOWN. Project owners select protected request
operations. The policy does not check breaker thresholds, state transitions, or
runtime behavior.

`REL-07` checks modeled Go calls returning `error` and TypeScript calls
returning `Promise`. Discarded Go error values and unobserved promises fail;
returned or thrown errors pass as propagated. Empty `catch` handlers fail,
while non-empty handlers are treated as handled. Error values assigned to
variables or used through unsupported expressions remain UNKNOWN when their
handling cannot be resolved.

`REL-08` rejects production Go `panic`, `os.Exit`, and `log.Fatal`/`log.Panic`
calls, plus TypeScript `process.exit`/`process.abort` when the receiver resolves
to Node.js `process`. Calls in recognized test files are excluded. A dynamic
TypeScript receiver or a possible Go process-termination interface call is
UNKNOWN because its behavior cannot be confirmed statically.

`REL-09` requires recognized resource handles to be released on every exit
path. Go uses the existing SSA alias and control-flow analysis for files,
network handles, and selected database resources. TypeScript recognizes direct
`node:fs` stream and file-handle variables released with `close()` or
`destroy()` in the same function. A visible release that is bypassed on some
exit path fails; unresolved ownership, aliases, and cross-function handoff are
UNKNOWN.

`REL-10` requires state-changing methods classified with
`idempotency_required: "true"` to call a designated check listed in
`idempotency_check_methods` before direct state updates. Go requires the
successful `error == nil` path to dominate the updates; TypeScript requires a
listed boolean check's successful branch to dominate them. Missing checks
fail, while unknown guard semantics or indirect state changes are UNKNOWN.

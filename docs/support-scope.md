# Support Scope Decision Record (I01)

Status: proposed for review. This document records a concrete baseline for I01; it does not claim that the listed support is implemented. The implementation plan remains the acceptance source of truth.

## Language and analysis targets

| Target | Proposed v1.0.0 baseline | Analyzer boundary |
|---|---|---|
| Go | Go 1.27.4, matching `go.mod` | Resolve packages with `go/packages`; use `go/ast` and `go/types` for syntax and symbols, and `golang.org/x/tools/go/ssa` plus call-graph analysis for interprocedural facts. Do not run the analyzed program or generators. |
| TypeScript | TypeScript 6.0.x; Node.js 24 or 26 LTS for the TypeScript compiler API | Resolve a project through its `tsconfig.json` and locally available declarations. The analyzer accepts a project-local TypeScript install or a preconfigured `NODE_PATH`. Do not run package scripts or fetch dependencies. Missing declarations and unresolved dynamic behavior reduce coverage and may produce UNKNOWN. |

TypeScript is selected as the second language from the candidate named in `implementation-plan.md`. The same System Model facts, Policy Manifest, and Rego modules must be usable for both languages. The supported library and framework patterns still need an explicit catalog and acceptance fixtures under I20–I23.

The Go analyzer will use the Go toolchain declared by `go.mod`; the TypeScript analyzer will use the stable TypeScript 6.0 compiler API, not execute application JavaScript. TypeScript 7.0 is excluded until its stable programmatic API is available. Dependency resolution is offline by default. A user may provide an already-resolved dependency tree, but CodePolicy will not invoke `go generate`, npm lifecycle scripts, or equivalent project commands. The I20 TypeScript slice reads root and nested `tsconfig.json` files, extracts declarations and compiler types, and resolves static import/export module references. I21 adds directly resolved calls and constructors, statement-level branches/loops/returns, and direct identifier flows through resolved function arguments and returns. I22 recognizes selected HTTP, database, cache, filesystem, process, logging, and tracing effects as evidence-backed System Model operations for common resolved TypeScript/JavaScript libraries. Coverage remains partial for dynamic calls and SQL, unsupported control-flow constructs, aliases, heap/property state, implicit flows, path-sensitive conditions, and libraries outside the operation catalog.

The I22 TypeScript operation catalog is intentionally symbol- and syntax-based:

| Operation family | Recognized patterns | Evidence and limits |
|---|---|---|
| HTTP | Global `fetch`; `axios`, `got`, and `undici` request/get/post/put/patch/delete/head calls | A literal absolute HTTP(S) URL contributes only its hostname. A literal method is recorded. Relative or computed URLs and missing methods remain unresolved. |
| TLS verification | `node:tls` `connect`; `node:https` `request`/`get` and `new Agent(...)` calls with directly visible options | A literal `rejectUnauthorized: false` is reported as disabled; literal `true` is accepted. Dynamic settings and object spreads are UNKNOWN. Other clients and framework-specific TLS options remain outside this slice. |
| Plain HTTP enforcement | Go `net/http` `Get`, `Head`, `Post`, `PostForm`, `NewRequest`, and `NewRequestWithContext`; TypeScript global `fetch` and `axios`/`got`/`undici` request methods | A literal absolute HTTP(S) URL resolves its scheme. Dynamic, relative, or indirect URLs are UNKNOWN. SEC-07 applies only to functions classified with `plaintext_http_forbidden: true`; this does not infer destination policy or cover unlisted clients. |
| Credential literals | Go top-level `string` `const`/`var` declarations with constant string initializers; TypeScript variable declarations initialized by string literals | Literal contents are never copied into the System Model. Explicit `security_role: credential` classification produces a finding; credential-like unclassified declaration names produce UNKNOWN. Dynamic values and unsupported declaration forms are outside this static-literal check. |
| Database | `pg`, `mysql`, `mysql2`, `sequelize`, and `knex` query/execute/raw calls; Prisma Client read/write methods | A leading SQL keyword classifies a literal query as read/write or transaction begin/commit/rollback. Dynamic or unrecognized SQL is an unknown `database.query`. Prisma methods are mapped by resolved symbol name. |
| Cache | Common read/write methods from `redis`, `ioredis`, and `@redis/client` | The package symbol and source call site are recorded; key values and cache state are not inferred. |
| Filesystem and processes | Go `os/exec.Command`/`CommandContext`; selected `node:fs`, `node:fs/promises`, `fs`, `node:child_process`, and `child_process` calls | Literal file paths are retained with exact resolution. SEC-10 checks direct function-parameter flows into command arguments when the containing function is classified `untrusted_input: "true"`; aliases and transformations are UNKNOWN. Resource lifetime and process outcomes are not inferred. |
| API routes | Express `get`, `post`, `put`, `patch`, `delete`, `head`, `options`, and `all` registrations | Literal paths and inline handler declarations are recorded. Dynamically supplied handlers and route contracts remain unknown. |
| Logging, tracing, and timeout | Global `console` methods, common `winston`/`pino`/`bunyan` methods, selected `@opentelemetry/api` span methods, and `AbortSignal.timeout` | Log message values are not copied into the model. Timeout duration is exact only when its argument is a numeric literal. |
| Cancellation propagation | Go inbound `context.Context`, supported `context` derivations, `net/http`, `database/sql`/sqlx context calls, and `os/exec.CommandContext`; TypeScript `AbortSignal` on supported HTTP and database options | Contextless operations fail; `context.Background`/`TODO` do not count as propagated cancellation. Arbitrary helper returns, unresolved aliases, and dynamic option objects are UNKNOWN. Calling a Go `CancelFunc` is not verified by REL-03. |
| Retry boundaries | Go `retry-go` (`Do`, `DoWithData`), `cenkalti/backoff` v4 (`Retry`, `RetryNotify`) and v5 (`Retry`); TypeScript `p-retry` and `async-retry` | REL-04 checks direct HTTP request operations inside a statically resolved callback. Repository owners select protected request operations with `retry_required: "true"`. Dynamic callbacks and indirect request helpers are UNKNOWN; retry counts and backoff configuration are not checked. |
| Retry limits | Go `retry-go` attempt options and error-returning calls in error-retry loops; TypeScript `p-retry`, `async-retry`, and Promise-returning calls in error-retry loops | REL-06 rejects explicit unbounded retries, treats dynamic limits as UNKNOWN, and accepts recognized finite attempt bounds. Indirect helper behavior and unsupported loop shapes remain unresolved. |
| Circuit breakers | Go `github.com/sony/gobreaker` (`CircuitBreaker.Execute`); TypeScript Cockatiel `CircuitBreakerPolicy.execute` | REL-05 checks direct HTTP request operations inside a statically resolved callback. Repository owners select protected requests with `circuit_breaker_required: "true"`. Dynamic callbacks and indirect request helpers are UNKNOWN; breaker thresholds and runtime state are not checked. |
| Error handling | Go calls with statically known `error` results; TypeScript calls returning `Promise` | REL-07 detects discarded Go results, unobserved promises, propagation by return/throw, and empty `catch` blocks. Aliased results and unsupported exception paths are UNKNOWN. |
| Panic-like termination | Go `panic`, `os.Exit`, and `log.Fatal`/`log.Panic`; TypeScript Node.js `process.exit`/`process.abort` | REL-08 rejects recognized production operations and ignores recognized test files. Dynamic TypeScript receivers and possible Go process-termination interface calls are UNKNOWN. |
| Resource release | Go files, network connections/listeners, and selected database handles; TypeScript direct `node:fs` stream/file handles | REL-09 requires a release on every exit path. Go uses SSA aliases and control flow; TypeScript recognizes same-function direct handles closed with `close()`/`destroy()`. A known release skipped on some exit path fails; unresolved ownership and cross-function handoff are UNKNOWN. |
| Idempotency guards | Methods classified with `idempotency_required: "true"` and designated `idempotency_check_methods` | REL-10 requires a designated check to succeed before direct state changes. Go recognizes error-nil control flow; TypeScript recognizes a boolean check's successful `if` branch. Missing checks fail; unsupported guards and indirect state changes are UNKNOWN. |
| Structured logger selection | Go `log`, `log/slog`; TypeScript `console`, `winston`, `pino`, and `bunyan` recognized calls | OBS-06 checks recognized log operations against `structured_logger_modules` on their containing function. A disallowed module fails; missing configuration or unresolved modules are UNKNOWN. The classification identifies which allowed modules provide structured logging. |
| Sensitive data access audit | Go and TypeScript `database.read`, `file.read`, and `cache.read` operations in methods classified with `sensitive_data_access: "true"` | OBS-01 requires an exact method listed in `audit_methods` and a successful branch that dominates each recognized read. Go recognizes error-nil control flow; TypeScript recognizes direct boolean guards. Missing audit calls fail; unsupported guards or unavailable control-flow locations are UNKNOWN. Other reads, indirect effects, and library calls outside the semantic catalog are not inferred. |
| Administrator audit | Methods classified with `admin_operation: "true"` and designated `audit_methods` | OBS-02 requires a successful audit check before direct state updates. Go recognizes error-nil control flow; TypeScript recognizes a boolean check's successful `if` branch. Missing checks fail; unsupported guards and indirect state changes are UNKNOWN. |
| Error-path logging | Methods classified with `error_logging_required: "true"` | OBS-03 checks statically resolved Go calls returning `error` and direct TypeScript `Promise.catch` callbacks. Each recognized error failure path or callback must contain a supported log operation. Missing logs fail; unresolved calls, callbacks, and unsupported control flow are UNKNOWN. Logging in indirect helpers is not inferred. |

This catalog does not imply full TypeScript semantic coverage. Unclassified external calls, dynamic queries, and unresolved operation parameters retain partial coverage and source diagnostics; downstream policies must treat missing facts as UNKNOWN.

For mixed Go/TypeScript repositories, I23 combines both validated language models, unions their language lists, and conservatively merges feature coverage. A feature supported by only one analyzer is reported as partial at repository scope. Cross-language call and type references remain unresolved and must produce UNKNOWN where a policy depends on them.

## Policy evaluation

| Item | Proposed baseline |
|---|---|
| Policy language | Rego v1 |
| Evaluator | OPA v1.23.0, pinned in the Go dependency graph and updated through reviewed dependency changes; use OPA's low-level `v1/rego` Go API for local evaluation |
| System Model | JSON schema version `0.1` for the first implementation; changes that break consumers require a schema version change |
| Evaluation | Evaluate the model in memory through OPA's Go API; disable external and nondeterministic built-ins, enforce a per-policy deadline, and reject malformed or untrusted policy bundles before evaluation |

The evaluator isolation and resource-control implementation is an I15 deliverable. The in-process API alone is not considered a security boundary; I15 must establish and test the resource limits and the policy trust boundary before release.

## License

The project license is MIT (SPDX identifier `MIT`), as selected by the repository owner. The canonical text is in `LICENSE`; I25 must add notices for bundled or redistributed dependencies.

## Build and distribution targets

The proposed release targets are Linux amd64, Linux arm64, macOS arm64, macOS amd64, and Windows amd64. CI must build and run applicable tests on each supported target or document a justified cross-compilation strategy. TypeScript analysis requires a compatible Node.js LTS runtime unless the analyzer can bundle the compiler API without relying on application-installed Node packages.

The existing Go CI now runs Format, Test, and Build on all five targets. `.gitattributes` preserves LF in Go source files so the formatting check behaves consistently on Windows.

## Initial performance budget

On a GitHub-hosted 4-core, 16-GiB Linux runner, a cold end-to-end analysis and evaluation of a deterministic fixture repository containing 100,000 source lines across Go and TypeScript should complete within 120 seconds and remain below 4 GiB peak resident memory. The benchmark must include type and call analysis, model validation, and all reference policies. It must exclude dependency downloads and should report per-stage timings separately. This is an initial budget to validate and refine in I24 with a representative repository; it is not evidence of current performance.

## Decisions still requiring implementation evidence

- Confirm the TypeScript 6.0 compiler API and supported package patterns through I20–I23 fixtures.
- Confirm the OPA Go API and Rego v1 compatibility at the pinned release.
- Add the canonical MIT license text and dependency notices required for distribution.
- Validate the platform matrix and benchmark fixture in CI.
- Publish precise limits for reflection, cgo, dynamic dispatch, external implementations, and cross-language references.

## References

- [Go 1.27.4 release notes](https://go.dev/doc/devel/release#go1.27.4)
- [OPA releases](https://github.com/open-policy-agent/opa/releases)
- [OPA integration guidance for the Go API](https://www.openpolicyagent.org/docs/integration)
- [TypeScript release information](https://www.typescriptlang.org/)
- [TypeScript 7.0 API status](https://devblogs.microsoft.com/typescript/announcing-typescript-7-0/)
- [Node.js release schedule](https://nodejs.org/en/about/previous-releases)


## API contracts (I18)

API-01 currently scans repository-local OpenAPI and Swagger YAML, JSON, and YML
documents without network access. It skips generated and dependency directories,
and limits each document to 2 MiB and the repository scan to 128 valid documents.
A named but malformed OpenAPI document is retained as partial coverage so that
the policy reports UNKNOWN instead of treating the contract as absent.

The route catalog currently includes Go `net/http.ServeMux` registrations and
the supported TypeScript Express route calls inside modeled functions extracted by the language
analyzers. Calls in module initializers are not yet modeled. API-01 compares literal HTTP method and path pairs. Dynamic route
expressions, routes from unsupported frameworks, and contract endpoints for
which no implementation route is found remain UNKNOWN.

OpenAPI request and response schemas are detected. The current comparable
subset is JSON schemas with primitive, object, array, required-field, and
additional-properties constraints. Repository-local JSON Pointer references to
schemas are resolved with depth and cycle limits. External, missing, and
recursive references, composition keywords, and unsupported constraints remain
unresolved and produce UNKNOWN.

Go schema extraction currently covers direct `json.NewDecoder(request.Body).Decode(&value)`
and `json.NewEncoder(responseWriter).Encode(value)` calls in a typed
`net/http` handler. TypeScript extraction covers Express route handlers with a
concrete third `Request<Params, ResponseBody, RequestBody>` type argument and
`Response.json(value)` calls with an inferable static payload type. Dynamic
schemas, multiple response schemas that cannot be reduced to one comparable
shape, unsupported frameworks, and handlers outside the modeled route catalog
remain UNKNOWN. API-01 is verified for the supported schema subset: Go and TypeScript
source-to-evaluation fixtures cover route matching and primitive, object, and
array schemas, including PASS, FAIL, UNKNOWN, and evidence. Unsupported schema
constraints and unresolved references remain UNKNOWN as described above.


API-04 currently recognizes Go `net/http.Error` and `net/http.NotFound`
responses as `text/plain`, and Express `Response.status(code).json(value)`
when the status is a numeric literal in the 4xx/5xx range. The loader preserves
response content media types independently of schema support. The check matches
exact status codes, `4XX`/`5XX` ranges, or `default` entries. Dynamic statuses,
unsupported error writers, ambiguous media types, and routes without a recognized
error response remain UNKNOWN. It checks status and media type only; payload
schema validation and complete runtime error-path coverage remain unresolved.


API-05 requires a direct call from an exact Go or TypeScript route handler to a
function classified with `api_input_validator: "true"` when its matched
OpenAPI operation declares a request schema. Go currently extracts concrete
request schemas from direct JSON decoder calls; TypeScript uses concrete
Express request-body types. Unsupported schemas and unclassified or indirect
local helper calls remain UNKNOWN. The classification asserts that the helper
performs validation; the analyzer does not prove that the decoded body reaches
the helper or that validation covers every field.


API-06 uses an explicit `deprecated_api: "true"` classification on a function
and the shared call graph to detect exact calls from Go and TypeScript. Possible
dispatch and incomplete call-graph coverage remain UNKNOWN. Language-specific
documentation annotations such as `@deprecated` are not yet extracted
automatically.


API-07 uses the `db_write_forbidden_methods` classification on an extracted
route handler. For exact routes with a restricted method, it follows exact call
edges and fails if a reachable source operation is classified
`database.write`. Unresolved routes, unresolved calls, possible dispatch, and
dynamic database queries remain UNKNOWN. The rule does not infer which methods
are semantically read-only; project owners choose the restricted method set.
Go uses the current `database/sql`, `sqlx`, and GORM operation catalog.
TypeScript uses the documented `pg`, `mysql`, `mysql2`, `sequelize`,
`knex`, and Prisma operation catalog.



API-08 requires explicit classifications on selected interfaces and concrete
types: `api_interface_implementation_required` plus a unique
`api_interface_key` on each interface, and `implements_api_interface` with
the same key on each declared implementation. Missing implementations fail;
partial type coverage is UNKNOWN. The classification is the project owner's
assertion of conformance, not an independent method-signature comparison.
Go projects can use a compile-time assignment and TypeScript can use an
`implements` clause to make the compiler check that assertion.

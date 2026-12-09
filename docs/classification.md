# Project classifications

Project classifications add repository-specific meaning to System Model nodes
without embedding policy IDs in the analyzers. This configuration is JSON; the
Policy Manifest uses its separately versioned YAML format.

```json
{
  "version": "1",
  "classifications": [
    {
      "selector": {
        "kind": "package",
        "name": "example.com/app/internal/domain"
      },
      "values": {
        "layer": "domain",
        "component": "orders"
      }
    },
    {
      "selector": {
        "kind": "function",
        "name": "Authorize"
      },
      "values": {
        "role": "authorization"
      }
    }
  ]
}
```

Selectors support exact `id`, `kind`, `name`, and source-relative `path`
matches. All supplied fields must match, and every declaration must select
exactly one node. Add fields when a name is ambiguous. Classification values
are written to the node's `attributes.codepolicy` object and recorded as
`classification.declared` facts with declared provenance and evidence.

Classification keys are single-valued per node. Repeating the same value is
idempotent; conflicting values, including values that disagree with existing
model attributes, are configuration errors. A missing target is also an error,
so a stale classification cannot be silently ignored.

The classifier returns a new model and does not mutate its input. Classification
does not imply that an analyzer-derived fact exists; policies must still check
the relevant feature coverage and diagnostics before treating missing facts as
absence.

For REL-04, mark each external HTTP request that must be retried by selecting
its `network.request` operation and setting `retry_required: "true"`:

```json
{
  "version": "1",
  "classifications": [
    {
      "selector": {"kind": "operation", "name": "network.request", "path": "src/payment-client.ts"},
      "values": {"retry_required": "true"}
    }
  ]
}
```

The selector must identify exactly one request. REL-04 recognizes Go
`retry-go`/`backoff` callbacks and TypeScript `p-retry`/`async-retry` callbacks;
an unresolved callback produces UNKNOWN.

For REL-05, use the same operation selector with the value
`circuit_breaker_required: "true"` for each protected request. Go recognizes a
direct request callback passed to `github.com/sony/gobreaker`'s `Execute`;
TypeScript recognizes a direct request callback passed to a Cockatiel
`CircuitBreakerPolicy.execute`. An unresolved callback produces UNKNOWN.

For an HTTP request whose destination component is known by the repository
owner, classify that request operation with `destination_component`. Classify
the local route handler with the same `component` value. The classifier can
then promote a method/path candidate to an exact `component.communication`
fact, provided the URL and request signature are exact and exactly one route in
that component matches. The request operation ID can be selected from the model
output, for example:

```json
{
  "version": "1",
  "classifications": [
    {
      "selector": { "id": "<network-request-operation-id>" },
      "values": { "destination_component": "orders" }
    },
    {
      "selector": {
        "kind": "function",
        "name": "HandleOrder",
        "path": "internal/orders/http.go"
      },
      "values": { "component": "orders" }
    }
  ]
}
```

This declaration is an explicit service mapping for the selected request; a
hostname alone is not treated as a component identity. Missing, ambiguous, or
conflicting matches keep the communication fact possible or unknown.


For DATA-06, mark sensitive-data access functions and the packages allowed to perform that access:

```json
{
  "version": "1",
  "classifications": [
    {
      "selector": { "kind": "package", "name": "example.com/app/internal/finance" },
      "values": { "component": "finance", "sensitive_data_access_allowed": "true" }
    },
    {
      "selector": { "kind": "function", "name": "ReadCustomer", "path": "internal/finance/customer.go" },
      "values": { "sensitive_data_access": "true" }
    }
  ]
}
```

For TypeScript, classify the project package by its relative `tsconfig` path, such as `tsconfig.json`; this package contains the source files in that project. Add `sensitive_data_access_allowed` and `component` to the package, then classify each access function with `sensitive_data_access: "true"`.

For Go, the package selector is the module-qualified package name shown in the System Model.

For DATA-01, classify functions that receive personal data with `personal_data_input: "true"`. For DATA-02, use `credential_input: "true"` for password or token parameters. For DATA-03, use `sensitive_external_input: "true"` for functions that may send designated sensitive values to external services. Direct parameter flows are checked in Go and TypeScript for the documented log and request patterns; aliases and transformations remain UNKNOWN.


For DATA-04, classify response handlers with `personal_data_input: "true"`. Go support recognizes standard HTTP response body writes; TypeScript support recognizes Express `response.json`. Direct parameter data is FAIL, while transformed values remain UNKNOWN when the response operation is recognized.

For DATA-08, classify functions that receive personal data with `personal_data_input: "true"`. Set `analytics_service: "true"` when requests in the function target an analytics service; use `analytics_service: "false"` only when the function's request destinations are known not to be analytics services. A missing service value leaves requests UNKNOWN because the destination service cannot be inferred from a hostname. The initial Go policy slice recognizes direct parameter flow to `net/http` request calls and treats indirect or unresolved flows as UNKNOWN.


For DOM-01, mark each function that performs a monetary calculation with `monetary_calculation: "true"`. Go source analysis reports FAIL when a floating-point value type occurs in that function's SSA values. Arithmetic on a custom named type whose underlying numeric type is unavailable in the language-independent model is UNKNOWN.

For DOM-02, classify each domain state type with `domain_state_type: "true"` and set `domain_state_change_methods` to the comma-separated method names that may change it (for example, `"SetBalance,Close"`). The Go rule checks direct field writes whose receiver type is identified by the analyzer. If method configuration is absent or the writer cannot be linked to a method declaration, the result is UNKNOWN.

For DOM-03, configure `domain_state_validation_methods` as a comma-separated exact method-name list on the same `domain_state_type` classification. The Go policy recognizes error-returning validators and requires the error-nil success branch to dominate every classified state field write. Boolean result checks or unsupported guard forms produce UNKNOWN.

For DOM-04, classify each payment method with `payment_operation: "true"` and set `idempotency_check_methods` to a comma-separated list of exact method names. The initial Go slice recognizes error-returning checks and requires the successful error-nil branch to dominate each direct field write. Boolean checks and methods without directly analyzable field writes return UNKNOWN; indirect database or cross-function effects are outside this slice.

For DOM-05, classify each transfer method with `transfer_operation: "true"`. The Go policy checks every resolved `database.write` operation in that method. A write must use the exact transaction handle returned by a `transaction.begin` operation whose commit/rollback attempts cover successful paths. Direct writes through `*database/sql.DB` are FAIL; an externally supplied or ambiguous `*sql.Tx` is UNKNOWN.

For DOM-06, classify the order confirmation method with `order_confirmation: "true"` and set `inventory_check_methods` to a comma-separated list of exact method names. The Go slice requires a listed error-returning check's error-nil branch to dominate every direct order-state field write. Boolean results and unsupported guards return UNKNOWN.

For DOM-07, classify each refund method with `refund_operation: "true"` and set `refund_approval_methods` to a comma-separated list of exact method names. The Go slice requires a listed error-returning approval's successful error-nil branch to dominate each direct refund-state field write. Boolean approval results and unsupported guards return UNKNOWN; indirect effects require additional data-flow support.

For DOM-08, classify high-impact business methods with `critical_business_operation: "true"` and set `audit_methods` to comma-separated exact method names. The Go slice requires a listed error-returning audit call's successful error-nil branch to dominate each direct business-state field write. Boolean audit results and unsupported guards return UNKNOWN; indirect effects require additional data-flow support.

For OBS-01, classify sensitive read methods with `sensitive_data_access: "true"` and set `audit_methods` to comma-separated exact method names. Recognized database, file, and cache reads must be dominated by a successful audit branch. Go supports error-nil guards and TypeScript supports direct boolean guards; unsupported guard forms and missing control-flow locations return UNKNOWN.

For OBS-03, classify methods that require error-path logging with `error_logging_required: "true"`. The Go slice checks statically resolved calls returning `error` and requires a recognized `log` or `log/slog` operation on the non-nil error branch. The TypeScript slice checks `Promise.catch` calls with a directly visible callback and requires a recognized log operation inside that callback. Missing logging fails; unresolved calls or handlers and unsupported control-flow shapes return UNKNOWN. Logging inside indirect helper functions is not inferred.

For DOM-09, classify each governed domain type with `domain_object_type: "true"` and set `domain_object_factory_methods` to a comma-separated list of exact, package-qualified Go function names (for example, `example.com/app.NewRefund`). The Go slice records named-struct composite literals, `new(T)`, conversions, and calls returning the classified type. Direct constructions must occur inside a listed factory; calls returning the type must target a listed factory. Unresolved type or call identity and missing factory configuration return UNKNOWN.


For SEC-11, classify tenant-scoped functions with `tenant_scope_required: "true"`
and tenant validation functions with `security_role: "tenant_validation"`.
A database read or write must be preceded by a call to the classified validator,
and the same direct tenant parameter must reach both the validator and the
database operation. An unclassified preceding call or unresolved flow produces
UNKNOWN. Go support covers `database/sql` and the supported `sqlx` and GORM
operations. TypeScript support covers the recognized `pg`, `mysql`,
`mysql2`, `sequelize`, `knex`, and `@prisma/client` database operations.


For API-05, classify validator functions with `api_input_validator: "true"`.
The route handler must call the classified function directly with an exact
call-graph edge. This is an owner assertion about the validator's behavior; the
current rule does not prove that the decoded body is passed to it or that every
field is checked. Unclassified local helper calls and indirect validator calls
remain UNKNOWN.


For API-06, classify deprecated functions with `deprecated_api: "true"`.
The policy reports exact source calls to those functions and requires complete
call-graph coverage. Possible dispatch, unresolved calls, and incomplete
coverage remain UNKNOWN. The analyzer does not infer language-specific
deprecation documentation annotations.

For API-07, classify each route handler with `db_write_forbidden_methods`, an
comma-separated HTTP method list (for example, `"GET,HEAD"`). The policy follows exact
call-graph edges from each matching route handler and fails when a reachable
operation is classified as `database.write`. An unresolved route, call, possible
dispatch, or dynamic database query on a restricted route is UNKNOWN. This
classification names the methods restricted for that handler; it does not
infer application-specific HTTP semantics.


For API-08, classify each required interface with
`api_interface_implementation_required: "true"` and a unique
`api_interface_key`. Classify each concrete type that the project declares as
an implementation with `implements_api_interface` set to the same key. For
example, use `example.com/orders.Store` on the interface and implementation
type. The analyzer checks that the selected interface and type declarations
exist and the policy matches their declared keys. The classification is an
owner assertion that the type conforms; CodePolicy does not independently
compare every interface method signature. In Go, use a compile-time assignment
to check conformance; TypeScript can use an `implements` clause. Incomplete
repository type analysis returns UNKNOWN.

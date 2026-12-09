# Go semantic operation coverage

The Go semantic extractor classifies only statically resolved external symbols
from the package and symbol list below. The call-site symbol and source
location are retained as evidence. Calls outside this list remain unclassified;
`semantic_operations` coverage stays `partial` and reports the count of
unclassified external calls.

| Package | Symbols | Operation fact |
|---|---|---|
| `database/sql` | `Query*`, `QueryRow*` | `database.read` |
| `database/sql` | `Exec*` | `database.write` |
| `database/sql` | `Open`, `OpenDB`, `Query*`, `QueryRow*`, `Begin*` | `resource.acquire` |
| `database/sql` | `Begin`, `BeginTx` | `transaction.begin` |
| `database/sql` | `Commit` | `transaction.commit` |
| `database/sql` | `Rollback` | `transaction.rollback` |
| `database/sql` | `Close` | `resource.release` |
| `context` | `WithTimeout`, `WithTimeoutCause` | `reliability.timeout` |
| `github.com/jmoiron/sqlx` | `Query*`, `QueryRow*`, `Get`, `GetContext`, `Select`, `SelectContext` | `database.read` |
| `github.com/jmoiron/sqlx` | `Exec*`, `NamedExec*` | `database.write` |
| `github.com/jmoiron/sqlx` | `Beginx`, `BeginTxx`, `Commit`, `Rollback` | `transaction.*` |
| `github.com/jmoiron/sqlx` | `Query*`, `QueryRow*`, `Beginx`, `BeginTxx` | `resource.acquire` |
| `gorm.io/gorm` | `Find`, `First`, `Last`, `Take`, `Scan`, `Pluck`, `Count` | `database.read` |
| `gorm.io/gorm` | `Create`, `Save`, `Update*`, `Updates`, `Delete`, `Exec` | `database.write` |
| `gorm.io/gorm` | `Begin`, `Commit`, `Rollback` | `transaction.*` |
| `gorm.io/gorm` | `Begin` | `resource.acquire` |
| `github.com/redis/go-redis/v9` | `Get`, `MGet`, `HGet`, `HGetAll`, `SMembers`, `Exists` | `cache.read` |
| `github.com/redis/go-redis/v9` | `Set`, `MSet`, `HSet`, `SAdd`, `Del`, `Delete`, `Expire` | `cache.write` |
| `net/http` | `Get`, `Head`, `Post`, `PostForm`, `Do`, `NewRequest*`, `Client.Get`, `Client.Head`, `Client.Post`, `Client.PostForm`, `Client.Do` | `network.request` |
| `net/http` | `ResponseWriter.WriteHeader`, `Error`, `Redirect`, `NotFound` | `api.response` |
| `net/http` | `Do`, `Get`, `Head`, `Post`, `PostForm` | `resource.acquire` |
| `net` | `Dial*` | `network.connect` |
| `net` | `Listen*` | `network.listen` |
| `net` | `Dial*`, `Listen*` | `resource.acquire` |
| `os` | `Open`, `ReadFile` | `file.read` |
| `os` | `Create`, `WriteFile` | `file.write` |
| `os` | `Open`, `Create`, `OpenFile` | `resource.acquire` |
| `sync` | `Mutex.Lock`, `RWMutex.Lock`, `RWMutex.RLock` | `lock.acquire` |
| `sync` | `Mutex.Unlock`, `RWMutex.Unlock`, `RWMutex.RUnlock` | `lock.release` |
| `os` | `Remove`, `RemoveAll` | `file.delete` |
| `os/exec` | `Command`, `CommandContext` | `process.exec` |
| `log`, `log/slog` | `Print*`, `Fatal*`, `Panic*`, `Debug`, `Info`, `Warn`, `Error` | `log.write` |
| `net/http` | `Handle`, `HandleFunc` (package functions and `ServeMux` methods) | `api.route` |

The target table deliberately omits operations whose behavior depends on
runtime values or receiver state. `os.OpenFile` is not classified because its
flags can select read, write, or create behavior. ORM raw SQL calls are not
classified unless their symbol has an explicit operation rule. Cache and ORM
rules are based on resolved package paths, not method names alone.

For supported `net/http` client methods, absolute compile-time URL strings also
record the HTTP method and escaped path. The model drops URL queries, fragments,
credentials, and ports. Dynamic URLs, request objects passed to `Client.Do`,
and unsupported request construction patterns retain an unknown request
resolution. Method/path matches against an extracted local route produce a
`component.communication` fact with `certainty: possible`: this candidate does
not resolve the destination hostname to a server component. Until a declared
host-to-component mapping is available, policies requiring a proven service
destination must treat this as insufficient information. Dynamic destinations
and unsupported request patterns increase the unresolved count in
`component_communication` coverage.

For `net` address arguments that are compile-time string constants, the model
records only the parsed hostname. Invalid or dynamic addresses remain unknown.
A policy that requires a known destination must return `UNKNOWN` when this
value is absent.

For `net/http` route registrations, constant patterns are recorded with their
method and path. Go 1.22 method patterns such as `GET /items/{id}` retain the
method; older path-only patterns use `ANY`. Direct references to local handler
functions and inline function literals are linked to their function nodes.
Dynamic patterns and handlers that cannot be resolved are marked unknown and
increase the unresolved count in `api_contracts` coverage. Other routing
frameworks and response/authentication contracts are not inferred by this
extractor.

For selected `net/http` response calls, constant status codes are recorded as
`api.response` facts. Dynamic status values are unknown and increase the
unresolved count in `api_contracts` coverage. Response bodies and redirect
locations are not copied into the model.

For `database/sql`, sqlx, and GORM, resolved transaction begin/commit/rollback
calls are recorded as facts. SSA-linked commit and rollback facts refer to a
unique begin fact when the transaction handle is unambiguous. The analyzer does
not yet prove that every control-flow path reaches an allowed outcome, so
`transaction_state` coverage remains partial even when transaction identity is
known. For a same-function `Begin`, it can mark
`outcome_attempt_guarantee: all_success_paths` when the CFG proves that every
successful-begin path reaches a paired commit or rollback call (including a
deferred rollback registration). A branch returning the error associated with
that `Begin` is excluded because no transaction was created on that path.
Cross-function outcomes, error values that cannot be tied to the begin result,
and paths that return without an outcome remain unproven. The attribute means
an outcome is attempted or registered; it does not assert that commit succeeds.
If `os.Exit` or `syscall.Exit` is reachable after a deferred outcome
registration, the analyzer leaves the outcome unproven because process exit
does not run deferred calls. `runtime.Goexit` is treated as non-returning, but
its registered rollback defer is considered to run.
For a repository, `transaction_state` remains partial while any relevant
operation is unproven; its unresolved count excludes operations covered by this
same-function successful-path proof.

Supported `Close` calls preserve whether the source used `defer` in the Go
operation attributes. `Open`, `Query`, transaction-begin, dial/listen, and
selected HTTP response-producing calls are also recorded as resource
acquisitions. SSA links a unique acquisition value to a release receiver within
a function and across statically resolved argument and return edges; the
corresponding `resource.acquire` and `resource.release` facts refer to each
other. Direct `sync.Mutex` and `sync.RWMutex` lock/unlock calls are paired by
receiver identity as `lock.acquire` and `lock.release`; the `lock_mode` fact
attribute distinguishes `read` and `write` locks. Receiver identity follows
static argument and return edges, so lock/unlock calls in separate functions
can be linked when the alias is unique. Ambiguous or unresolved aliases remain
unlinked. The analyzer does not yet prove release or unlock on every exit
path, so `resource_state` coverage remains partial even when a handle pair is
known. For same-function pairs, the analyzer marks
`release_guarantee: all_exit_paths` on an acquisition only when its SSA
control-flow graph proves that every path after acquisition reaches a matching
release call or defer registration. When alternative release sites cover
different branches, each release fact carries
`release_set_guarantee: all_exit_paths` to identify its role in the proven set.
For tuple-returning acquisitions, a return branch is excluded from the proof
only when its nil check is data-flow linked to that acquisition's error result.
Other early returns after successful acquisition remain unresolved.
Early returns, reachable cycles, process exits, and missing CFG nodes keep the
pair unresolved. This proves that a release is attempted or registered on
every modeled path; it does not prove that `Close` succeeds or that panic
recovery and runtime behavior are modeled. Direct releases before `os.Exit` are
counted as attempts; a process exit reachable after a defer registration keeps
that pair unresolved because the defer will not run. The selected process exit
set includes `os.Exit`, `syscall.Exit`, and `log.Fatal*` calls. Cross-function
pairs receive this guarantee only when each helper has one statically resolved
call site, every path through each helper reaches its lock or unlock operation,
and the caller's CFG proves that every path from the acquisition helper to the
release helper reaches the latter. Ambiguous call sites or alternate helpers
remain linked by identity without the guarantee. The CFG treats
`runtime.Goexit` as a non-returning call while retaining the Go rule that
registered defers run during Goexit. `TryLock` and
`TryRLock` are not inferred because their acquisition depends on the returned
boolean.

For `context.WithTimeout` and `context.WithTimeoutCause`, compile-time
durations are recorded as signed nanoseconds. Dynamic or out-of-range duration
values are marked unknown and increase the unresolved count in `reliability`
coverage. This records the timeout scope; it does not prove that returned
cancellation functions are called or that the context reaches downstream work.

REL-03 separately tracks cancellation propagation for inbound `context.Context`
parameters and contexts derived by `context.WithCancel`, `WithCancelCause`,
`WithDeadline`, `WithDeadlineCause`, `WithTimeout`, or `WithTimeoutCause`.
Supported destinations are `http.NewRequestWithContext` through
`http.Client.Do`, context-aware `database/sql` and sqlx methods, and
`exec.CommandContext`. Contextless methods fail; `context.Background` and
`context.TODO` do not count as propagated cancellation. Helper-returned contexts
and unresolved aliases are UNKNOWN. This analysis does not verify that a
returned `CancelFunc` is eventually called.

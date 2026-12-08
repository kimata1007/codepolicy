# Database policies

`DB-01` requires a transaction for recognized database writes. It passes when
the source model links a write to a unique transaction begin on the same
handle. It fails for recognized writes through Go `database/sql.DB` and
TypeScript `pg.Pool` handles when no transaction is linked. Other unresolved
handle types remain UNKNOWN.

The current analyzers link only supported same-function handle flows. They do
not prove that every control-flow path reaches commit or rollback; transaction
coverage remains partial for those cases.

`DB-02` compares recognized writes within each function. It fails when writes
are proven to use different transactions or when a linked transactional write
is paired with a known non-transactional handle. It reports UNKNOWN when the
relationship between multiple writes cannot be established.

`DB-03` applies to writes linked to a recognized transaction. Go `database/sql`
updates are checked when the analyzer can identify the returned `error`, its
failure branch, and the matching transaction rollback. Every modeled error
branch must reach that rollback before returning or exiting. TypeScript support
is limited to direct `try`/`catch` blocks with a statically recognized rollback;
unsupported exception flow is UNKNOWN.

`DB-04` requires a recognized transaction to reach `Commit` or `Rollback` on
every modeled exit path after it begins successfully. Same-function Go and
TypeScript control-flow paths are checked. Incomplete control flow or an
outcome delegated to another function yields UNKNOWN.

`DB-05` rejects a recognized outbound HTTP request when a modeled path reaches
it after transaction begin and before any linked commit or rollback. It uses
the CFG to avoid flagging requests that occur only after transaction end.
Missing transaction-operation blocks or incomplete required CFG coverage yield
UNKNOWN.

`DB-06` requires every recognized database operation to belong to a function
classified with `role: repository`. A known operation in another classified
role fails; missing role or unresolved operations produce UNKNOWN.

`DB-07` uses a `database_access` classification of `read_only` or `read_write`.
Writes in read-only functions fail, while missing classifications or unresolved
operations produce UNKNOWN.

`DB-08` compares a statically extracted SQL table name with a declaration on
the source file node, using a key such as `table_owner_users: identity`, and
compares that owner with the `component` classification on the calling
function. It currently recognizes simple literal SELECT, INSERT, REPLACE,
UPDATE, DELETE, CREATE TABLE, ALTER TABLE, and DROP TABLE statements. Dynamic
SQL, CTEs, subqueries, and unsupported statement shapes produce UNKNOWN instead
of asserting table ownership.

`DB-09` passes for literal SQL strings that use bind parameters, fails when a
function classified with `untrusted_input: true` flows into a dynamically
constructed query, and reports UNKNOWN when a dynamic query has no resolved
classified source. The current flow recognition covers direct parameter use
and supported local transformations; aliases or paths the analyzers cannot
resolve remain UNKNOWN.

`DB-10` applies to functions classified with `requires_exclusive_lock: true`.
For Go, it requires a `sync.Mutex` or write-mode `sync.RWMutex` lock to cover
the database update in the modeled control-flow graph; a shared read lock does
not satisfy the rule. For TypeScript, it recognizes updates inside an
`async-mutex` `Mutex.runExclusive` callback. A dynamic SQL operation whose
read/write effect is unknown, an unsupported lock form, or incomplete required
analysis yields UNKNOWN. The Go rule proves lock acquisition before the update
and release after the update (or a paired deferred release proven on all exit
paths).

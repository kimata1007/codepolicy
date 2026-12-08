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

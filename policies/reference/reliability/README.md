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

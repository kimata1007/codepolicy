# Observability reference policies

`OBS-01` requires methods classified with `sensitive_data_access: "true"` to
call a method listed in `audit_methods` before each recognized database, file,
or cache read. The Go slice requires a successful error-nil branch to reach and
dominate the read; TypeScript requires a listed boolean check's successful
branch to dominate it. Missing audit calls fail. Unrecognized guards or missing
control-flow locations are UNKNOWN. Only read operations in the semantic
extractor's supported catalog are considered.

`OBS-02` requires methods classified with `admin_operation: "true"` to call a
method listed in `audit_methods` before directly updating state. Go requires
the successful error-nil branch to dominate the write; TypeScript requires a
listed boolean check's successful branch to dominate the write. Missing audit
calls fail, while unrecognized guard semantics or indirect state changes are
UNKNOWN.

`OBS-06` restricts recognized logging calls in a classified function to its
`structured_logger_modules` allowlist. Go recognizes standard `log` and
`log/slog` calls. TypeScript recognizes global `console` and selected
`winston`, `pino`, and `bunyan` calls. A module
outside the configured list fails; missing configuration or an unresolved
module is UNKNOWN. This check trusts the project classification that the listed
module provides structured logging; it does not inspect runtime formatting or
log payload contents.

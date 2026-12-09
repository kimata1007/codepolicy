# Observability reference policies

`OBS-06` restricts recognized logging calls in a classified function to its
`structured_logger_modules` allowlist. Go recognizes standard `log` and
`log/slog` calls. TypeScript recognizes global `console` and selected
`winston`, `pino`, and `bunyan` calls. A module
outside the configured list fails; missing configuration or an unresolved
module is UNKNOWN. This check trusts the project classification that the listed
module provides structured logging; it does not inspect runtime formatting or
log payload contents.

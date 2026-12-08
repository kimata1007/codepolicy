# Data management reference policies

| ID | Rule |
| --- | --- |
| DATA-01 | Classified personal-data inputs must not flow to log operations. Direct flows are FAIL; unproven logging in the classified function is UNKNOWN. |
| DATA-02 | Classified password or token inputs must not flow to log operations. Direct flows are FAIL; unproven logging in the classified function is UNKNOWN. |
| DATA-03 | Classified sensitive inputs passed directly to a Go external request URL are FAIL; unproven input flow to a request is UNKNOWN. |
| DATA-04 | Classified personal data written directly to a recognized Go HTTP response body or TypeScript Express `response.json` body is FAIL; uncertain response association or unproven flow is UNKNOWN. |
| DATA-05 | Classified sensitive data stored without a proven AEAD encryption step is FAIL; an unproven storage flow is UNKNOWN. Go file/database/cache writes and TypeScript `fs/promises.writeFile` are recognized. |
| DATA-06 | Sensitive data access from a classified package without the allowed-component declaration is FAIL; missing component classification is UNKNOWN. Go and TypeScript file reads are recognized. |
| DATA-07 | Classified sensitive data written to a recognized cache is FAIL; uncertain or unresolved cache writes are UNKNOWN. Go and TypeScript support Redis-family cache clients. |
| DATA-08 | Personal data sent to a classified analytics service is FAIL; unknown service identity or unproven transmission is UNKNOWN. |

DATA-01 classifies functions receiving personal data with `personal_data_input: "true"`. Go support recognizes standard log operations and `log/slog` calls; TypeScript support recognizes `console.log`. A direct function-parameter value passed to a log operation is FAIL. Aliases, transformations, and values hidden inside formatted strings remain UNKNOWN when a logging operation is present.

DATA-02 classifies functions receiving passwords or tokens with `credential_input: "true"`. Go support recognizes standard log operations and `log/slog`; TypeScript support recognizes `console.log`. A direct function-parameter value passed to a log operation is FAIL. The analyzer does not inspect secret formats, aliases, or indirect transformations; these cases remain UNKNOWN when a log operation is present.

DATA-03 classifies functions that handle sensitive data and make external requests with `sensitive_external_input: "true"`. Go support recognizes direct input use as a `net/http` request URL; TypeScript support recognizes direct input passed to `fetch`. Request bodies and transformed or indirect payloads are not proven and remain UNKNOWN where a request is recognized.

DATA-04 classifies response handlers with `personal_data_input: "true"`. Go support recognizes `http.ResponseWriter.Write`, `http.Error`, `io.WriteString`, and `fmt.Fprint`/`Fprintf`/`Fprintln` calls whose writer is a `net/http.ResponseWriter`; TypeScript support recognizes Express `response.json`. Direct classified parameter writes are FAIL. `encoding/json.Encoder.Encode` is recognized as a possible response write and remains UNKNOWN because the encoder's association with an HTTP response writer is not proven. Transformed or indirect values also remain UNKNOWN because masking is not proven. A handler with no recognized response-body write passes within this analysis scope.


DATA-05 classifies functions that accept designated sensitive storage data with `sensitive_storage_input: "true"`. Go support recognizes database, file, and cache writes, and treats the standard `crypto/cipher.AEAD.Seal` call as encryption only when its output is directly stored and its input is the classified parameter. TypeScript support recognizes `fs/promises.writeFile`. A direct plaintext parameter passed to a recognized storage call is FAIL; aliases, transformations, unresolved storage, or an unproven encryption result are UNKNOWN. It does not infer database schemas, persistent fields, key management quality, or encryption at rest provided by infrastructure.


DATA-06 classifies functions that access designated sensitive data with `sensitive_data_access: "true"`. Classify each containing package with `component` and set `sensitive_data_access_allowed: "true"` only for approved components. A recognized read or write in an explicitly classified but unapproved component is FAIL; missing component identity is UNKNOWN. Go support recognizes database, cache, and file read/write operations; TypeScript support recognizes `fs/promises.readFile`. Both treat recognized operations in a marked function as sensitive-data access. The model resolves the containing package directly for Go and through the source file for TypeScript. It does not infer table schemas or follow access through unclassified helper functions.


DATA-07 classifies functions that handle designated data that must not be cached with `sensitive_cache_data: "true"`. Go and TypeScript support recognize Redis-family cache writes represented as `cache.write` facts (`go-redis/v9` in Go; `redis`, `ioredis`, and `@redis/client` in TypeScript). A recognized cache write in the classified function is FAIL; an uncertain cache operation or unresolved call is UNKNOWN. It does not infer cache clients hidden behind unclassified helpers, indirect stores, or values transformed before a cache operation.


DATA-08 classifies functions receiving personal data with `personal_data_input: "true"` and classifies the service used by that function with `analytics_service: "true"` or `analytics_service: "false"`. Go support recognizes `net/http` request operations; TypeScript support recognizes global `fetch` calls. A direct personal-data parameter passed to a classified analytics request is FAIL. A missing service classification, indirect flow to an analytics request, or unresolved call in a function not explicitly marked non-analytics is UNKNOWN. The service marker applies to requests in that function; functions issuing requests to multiple services should be split or kept unclassified. It does not infer service identity from hostnames or follow data through helper functions.

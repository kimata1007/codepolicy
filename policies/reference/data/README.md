# Data management reference policies

| ID | Rule |
| --- | --- |
| DATA-01 | Classified personal-data inputs must not flow to log operations. Direct flows are FAIL; unproven logging in the classified function is UNKNOWN. |
| DATA-02 | Classified password or token inputs must not flow to log operations. Direct flows are FAIL; unproven logging in the classified function is UNKNOWN. |
| DATA-03 | Classified sensitive inputs passed directly to a Go external request URL are FAIL; unproven input flow to a request is UNKNOWN. |
| DATA-04 | Classified personal data written directly to a recognized Go HTTP response body is FAIL; uncertain response association or unproven flow is UNKNOWN. |
| DATA-05 | Classified sensitive data stored without a proven AEAD encryption step is FAIL; an unproven storage flow is UNKNOWN. |
| DATA-06 | Sensitive data access from a classified package without the allowed-component declaration is FAIL; missing component classification is UNKNOWN. |\n| DATA-07 | Classified sensitive data written to a recognized cache is FAIL; transformed or unresolved cache writes are UNKNOWN. |

DATA-01 classifies functions receiving personal data with `personal_data_input: "true"`. The initial Go implementation recognizes standard log operations and `log/slog` calls represented as `log.write` facts. It does not inspect data schemas, aliases, transformations, or values hidden inside formatted strings. These cases remain UNKNOWN when a logging operation is present.

DATA-02 classifies functions receiving passwords or tokens with `credential_input: "true"`. It uses the same conservative Go `log.write` and direct-parameter flow model as DATA-01. The analyzer does not inspect secret formats or indirect transformations.

DATA-03 classifies functions that handle sensitive data and make external requests with `sensitive_external_input: "true"`. The first Go slice detects direct input use as an HTTP request URL. Request bodies and other transformed or indirect payloads are not yet proven and remain UNKNOWN where a request is recognized.

DATA-04 classifies response handlers with `personal_data_input: "true"`. The Go slice recognizes `http.ResponseWriter.Write`, `http.Error`, `io.WriteString`, and `fmt.Fprint`/`Fprintf`/`Fprintln` calls whose writer is a `net/http.ResponseWriter`. Direct classified parameter writes are FAIL. `encoding/json.Encoder.Encode` is recognized as a possible response write and remains UNKNOWN because the encoder's association with an HTTP response writer is not proven. Transformed or indirect values also remain UNKNOWN because masking is not proven. A handler with no recognized response-body write passes within this analysis scope.


DATA-05 classifies functions that accept designated sensitive storage data with `sensitive_storage_input: "true"`. The Go slice recognizes database, file, and cache writes, and treats the standard `crypto/cipher.AEAD.Seal` call as encryption only when its output is directly stored and its input is the classified parameter. A direct plaintext parameter passed to a recognized storage call is FAIL; aliases, transformations, unresolved storage, or an unproven encryption result are UNKNOWN. It does not infer database schemas, persistent fields, key management quality, or encryption at rest provided by infrastructure.


DATA-06 classifies functions that access designated sensitive data with `sensitive_data_access: "true"`. Classify each containing package with `component` and set `sensitive_data_access_allowed: "true"` only for approved components. A recognized read or write in an explicitly classified but unapproved component is FAIL; missing component identity is UNKNOWN. This Go slice recognizes database, cache, and file read/write operations and treats all such operations in a marked function as sensitive-data access. It does not infer table schemas or follow access through unclassified helper functions.


DATA-07 classifies functions that handle designated data that must not be cached with `sensitive_cache_data: "true"`. The Go slice recognizes Redis v9 cache writes represented as `cache.write` facts. A direct classified parameter passed to a recognized cache write is FAIL; an unproven flow to a recognized cache write or an unresolved call in the classified function is UNKNOWN. It does not infer cache clients hidden behind unclassified helpers, indirect stores, or values transformed before a cache operation.

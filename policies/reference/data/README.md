# Data management reference policies

| ID | Rule |
| --- | --- |
| DATA-03 | Classified sensitive input passed directly to a Go external request URL is FAIL; unproven input flow to a request is UNKNOWN. |\n| DATA-02 | Classified password or token inputs must not flow to log operations. Direct flows are FAIL; unproven logging in the classified function is UNKNOWN. |\n| DATA-01 | Functions classified with `personal_data_input: "true"` must not pass their input parameters directly to log operations. Direct flows are FAIL; logging in the classified function without direct-flow proof is UNKNOWN. |

Classify a function that receives personal data with `personal_data_input: "true"`. The initial Go implementation recognizes standard log operations and `log/slog` calls represented as `log.write` facts. It does not inspect data schemas, aliases, transformations, or values hidden inside formatted strings. These cases remain UNKNOWN when a logging operation is present.


DATA-02 classifies functions receiving passwords or tokens with `credential_input: "true"`. It uses the same conservative Go `log.write` and direct-parameter flow model as DATA-01. The analyzer does not inspect secret formats or indirect transformations.


DATA-03 classifies functions that handle sensitive data and make external requests with `sensitive_external_input: "true"`. The first Go slice detects direct input use as an HTTP request URL. Request bodies and other transformed or indirect payloads are not yet proven and remain UNKNOWN where a request is recognized.

| DATA-04 | Classified personal data written directly to a Go HTTP response body is FAIL; a response body without a direct-flow proof is UNKNOWN. |

DATA-04 classifies response handlers with `personal_data_input: "true"`. The Go slice recognizes `http.ResponseWriter.Write` and `http.Error` response bodies. Direct parameter writes are FAIL; transformed or indirect values remain UNKNOWN because masking is not proven. A handler with no recognized body response passes this policy within the declared analysis scope.

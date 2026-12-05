# Data management reference policies

| ID | Rule |
| --- | --- |
| DATA-01 | Functions classified with `personal_data_input: "true"` must not pass their input parameters directly to log operations. Direct flows are FAIL; logging in the classified function without direct-flow proof is UNKNOWN. |

Classify a function that receives personal data with `personal_data_input: "true"`. The initial Go implementation recognizes standard log operations and `log/slog` calls represented as `log.write` facts. It does not inspect data schemas, aliases, transformations, or values hidden inside formatted strings. These cases remain UNKNOWN when a logging operation is present.

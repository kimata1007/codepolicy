# Domain-specific reference policies

| ID | Rule |
| --- | --- |
| DOM-01 | Floating-point values in classified monetary calculations are FAIL; unsupported custom numeric representations are UNKNOWN. |

DOM-01 classifies each monetary calculation function with `monetary_calculation: "true"`. The Go slice recognizes `float32` and `float64` values in the function's SSA model. Arithmetic over a custom named numeric type is UNKNOWN because the shared System Model does not expose the underlying representation. It does not infer monetary meaning from variable names or schemas.

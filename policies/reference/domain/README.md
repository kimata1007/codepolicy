# Domain-specific reference policies

| ID | Rule |
| --- | --- |
| DOM-01 | Floating-point values in classified monetary calculations are FAIL; unsupported custom numeric representations are UNKNOWN. |

DOM-01 classifies each monetary calculation function with `monetary_calculation: "true"`. The Go slice recognizes `float32` and `float64` values in the function's SSA model. Arithmetic over a custom named numeric type is UNKNOWN because the shared System Model does not expose the underlying representation. It does not infer monetary meaning from variable names or schemas.

| DOM-02 | State field writes on classified types must occur inside the configured method set. Missing method configuration or unresolved writer identity is UNKNOWN. |

For DOM-02, classify the state-owning type with `domain_state_type: "true"` and list its approved receiver methods in `domain_state_change_methods`, as a comma-separated exact method-name list. The Go slice checks direct SSA field writes on the classified type. Writes through memory aliases that cannot be attributed to a concrete field remain outside this initial slice and must not be used to claim broader coverage.

# Domain-specific reference policies

| ID | Rule |
| --- | --- |
| DOM-01 | Floating-point values in classified monetary calculations are FAIL; unsupported custom numeric representations are UNKNOWN. |

DOM-01 classifies each monetary calculation function with `monetary_calculation: "true"`. The Go slice recognizes `float32` and `float64` values in the function's SSA model. Arithmetic over a custom named numeric type is UNKNOWN because the shared System Model does not expose the underlying representation. The TypeScript slice extracts binary arithmetic and compound assignments (`+`, `-`, `*`, `/`, `%`, `**`) plus unary `+`, `-`, `++`, and `--` with compiler-resolved operand and result types: `number` arithmetic is FAIL, `bigint` arithmetic is allowed, and `any`/`unknown` type information is UNKNOWN. It does not infer monetary meaning from variable names or schemas.

| DOM-02 | State field writes on classified types must occur inside the configured method set. Missing method configuration or unresolved writer identity is UNKNOWN. |

For DOM-02, classify the state-owning type with `domain_state_type: "true"` and list its approved methods in `domain_state_change_methods`, as a comma-separated exact method-name list. The Go slice checks direct SSA field writes on the classified type. The TypeScript slice recognizes direct class property writes in methods and functions, including assignments, compound assignments, and increment/decrement operators. Computed property names, writes through aliases that cannot be resolved to a class field, and inherited/dynamic dispatch remain outside this slice and must not be used to claim broader coverage.

| DOM-03 | Require a successful designated validation before each domain state field write. Unsupported validation result/guard patterns return UNKNOWN. |

For DOM-03, configure `domain_state_validation_methods` on the classified state type. The Go slice recognizes exact calls to listed methods returning `error`, checks an `error == nil` / `error != nil` guard, and requires the successful branch to dominate each SSA field store. The TypeScript slice recognizes exact calls to listed methods returning `boolean` when the call is the direct condition of an `if` statement (optionally parenthesized or negated); the corresponding successful branch must dominate each direct class-field write. Missing validation is FAIL. Unrecognized return types, compound conditions, indirect writes, and incomplete control-flow analysis are UNKNOWN or outside the direct-field-write slice. Dominance extraction is bounded; the analyzer reports incomplete control-flow coverage when the bound is exceeded.

| DOM-04 | Classified payment methods must successfully check idempotency before direct state writes; unsupported check semantics return UNKNOWN. |

For DOM-04, classify the payment method with `payment_operation: "true"` and list accepted check methods in `idempotency_check_methods`. The Go slice requires the error-nil success branch from an exact designated call to dominate every direct field store in that method. The TypeScript slice recognizes a listed method returning `boolean` when its call is the direct condition of an `if` (optionally parenthesized or negated), and requires its successful branch to dominate each direct class-field write. Missing checks are FAIL; unrecognized guards or missing configuration are UNKNOWN. Indirect database and cross-function effects are outside this slice.

| DOM-05 | Classified transfer methods must write through a transaction handle with successful-path commit/rollback attempts. Direct database writes are FAIL; unresolved transaction identity is UNKNOWN. |

For DOM-05, classify transfer methods with `transfer_operation: "true"`. The Go slice uses exact `database.write` receiver identity to link writes to one `transaction.begin` and requires its `outcome_attempt_guarantee` to be `all_success_paths`. Direct `*database/sql.DB` writes are FAIL. An externally supplied or ambiguous `*sql.Tx`, missing write fact, or unproven outcome is UNKNOWN. The TypeScript slice recognizes SQL string-literal BEGIN, COMMIT, and ROLLBACK operations on the same exact local connection handle. A BEGIN must dominate each write, and a COMMIT or ROLLBACK must dominate normal method exit; direct writes through a `pg.Pool` are FAIL. A caller-supplied `PoolClient`, unresolved handle, unsupported client library, non-literal SQL, or unproven transaction outcome is UNKNOWN. Connection aliasing, transaction helpers, and cross-function transactions are outside this slice.

| DOM-06 | Classified order confirmation methods must pass a designated inventory check before each direct order-state field write. Unsupported check results/guards are UNKNOWN. |

For DOM-06, classify the confirmation method with `order_confirmation: "true"` and list exact inventory-check methods in `inventory_check_methods`. The Go slice recognizes error-returning checks and requires the successful error-nil branch to dominate each direct SSA field store. Boolean checks and unsupported guards are UNKNOWN; indirect state effects remain outside this slice. The TypeScript slice classifies the confirmation method with `order_confirmation: "true"` and `inventory_check_methods`. It recognizes a listed method returning `boolean` when called as a direct `if` condition (optionally negated), and requires the successful branch to dominate each direct class-field write. Missing checks are FAIL; calls without a recognized guard or missing configuration are UNKNOWN. Compound conditions, indirect state effects, and checks across function boundaries are outside this slice.

For DOM-07, classify each refund method with `refund_operation: "true"` and list exact approver names in `refund_approval_methods`. This Go slice requires the error-nil branch of a listed approval call to dominate direct refund state writes. Boolean approvals and unsupported guard patterns return UNKNOWN.

For DOM-08, classify important business methods with `critical_business_operation: "true"` and list exact audit method names in `audit_methods`. This Go slice requires the error-nil branch of a listed audit call to dominate direct business-state writes. Boolean audit results and unsupported guards return UNKNOWN.

For DOM-09, classify a domain type with `domain_object_type: "true"` and set `domain_object_factory_methods` to exact package-qualified Go factory names. The Go analyzer extracts named-struct literals, `new(T)`, conversions, and calls returning the type. Unresolved identity and missing configuration are UNKNOWN.

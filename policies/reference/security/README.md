# Security reference policies

This directory contains the security reference policies from I18 as they are implemented.

| ID | Rule |
| --- | --- |
| SEC-01 | API routes whose handlers are classified as authentication-required must call a classified authentication function. |
| SEC-02 | Data updates in classified protected functions must follow an authorization call. |
| SEC-03 | An authorization failure path must not reach a protected data update. |
| SEC-04 | Administrator-only updates require the designated permission check. |
| SEC-05 | Classified external values reaching database updates must pass a classified validator on the same direct parameter. |

Classify protected handler functions with `authentication_required: "true"`
and authentication functions with `security_role: "authentication"`. Exact
routes and direct calls can be evaluated. Missing or incomplete call evidence
produces UNKNOWN.

`classifications.example.json` shows the expected declarations. The Go source
tests cover PASS, FAIL, and UNKNOWN outcomes for both policies. SEC-02 requires
functions that protect data updates to use `authorization_required: "true"`;
authorization functions use `security_role: "authorization"`. A preceding call
whose purpose is unclassified, or incomplete call or operation evidence,
produces UNKNOWN. When the authorization function returns an `error`, the error
branch must return before the update and the nil branch must reach the update;
an unchecked result produces UNKNOWN.


SEC-05 proves same-function, direct-parameter flow from a classified external-input function parameter through a classified validator and into a database update. The validator's error path must return before the update. Aliases, field-based inputs, and interprocedural transformations are not inferred by this policy and remain UNKNOWN when the required relationship cannot be established.

SEC-06 extracts typed Go `crypto/tls.Config.InsecureSkipVerify` composite-literal values and direct field assignments. Constant `true` is a violation, constant `false` is accepted, and dynamic values are UNKNOWN. Other TLS implementations and indirect configuration flow are outside this extractor's current coverage.

SEC-07 classifies functions with `plaintext_http_forbidden: "true"`. For resolved Go `net/http` helpers with a constant absolute URL, HTTP is FAIL and HTTPS is PASS; dynamic or indirect request URLs are UNKNOWN.

SEC-08 classifies a storage function with `encryption_required: "true"` and an approved encryptor with `security_role: "encryption"`. It verifies that the classified call precedes each database update. The initial Go policy does not inspect the cryptographic algorithm or prove that the encryptor's return value is the value persisted; the classification is a trusted declaration and this limitation is explicit.


SEC-09 classifies credential declarations with `security_role: "credential"`. Constant string initializer values are never copied into the model or findings. A classified literal is FAIL; an unclassified credential-like name (password, token, secret, or API key) is UNKNOWN and needs an owner classification. The current extractor covers top-level Go const/var declarations with compile-time string values. Environment and other non-literal sources are not treated as hard-coded credentials.


SEC-10 classifies functions that receive untrusted command input with `untrusted_input: "true"`. Direct parameter flow into Go `os/exec.Command` or `CommandContext` is FAIL. A command in a classified function with no direct flow proof is UNKNOWN because alias and transformation coverage is incomplete. The initial policy does not yet model command construction through arbitrary wrappers or prove shell escaping.


SEC-11 classifies data-access functions with `tenant_scope_required: "true"` and tenant checks with `security_role: "tenant_validation"`. It requires the same direct function parameter to reach both the validator and each Go database read/write. It does not parse SQL semantics or prove authorization inside the validator; aliases and indirect tenant flow return UNKNOWN.

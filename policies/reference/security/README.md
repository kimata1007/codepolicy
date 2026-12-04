# Security reference policies

This directory contains the first security reference policy from I18.

| ID | Rule |
| --- | --- |
| SEC-01 | API routes whose handlers are classified as authentication-required must call a classified authentication function. |

Classify protected handler functions with `authentication_required: "true"`
and authentication functions with `security_role: "authentication"`. Exact
routes and direct calls can be evaluated. Missing or incomplete call evidence
produces UNKNOWN.

`classifications.example.json` shows the expected declarations. The Go source
tests cover an authenticated route, a route missing authentication, and a
route whose call graph is unresolved.

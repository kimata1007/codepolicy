# API reference policies

The API reference policies compare source-derived route and contract facts. They
do not execute the application or fetch OpenAPI references.

## API-01: OpenAPI routes and schemas

API-01 compares literal HTTP method/path pairs from repository-local OpenAPI or
Swagger documents with the routes currently extracted by the Go and TypeScript
analyzers.

| Condition | Result |
|---|---|
| An exact extracted source route has no matching contract | FAIL |
| A route expression is dynamic or route extraction is incomplete | UNKNOWN |
| A contract endpoint has no extracted source route | UNKNOWN |
| A matched contract declares request or response schemas | UNKNOWN for schema consistency |
| An OpenAPI file is malformed or exceeds scan limits | UNKNOWN for contract coverage |
| Routes and contracts match and no schemas need comparison | PASS |

The OpenAPI loader scans YAML, YML, and JSON files. It skips `.git`,
`node_modules`, `vendor`, `dist`, `build`, `coverage`, and `.cache`.
Each file is limited to 2 MiB and at most 128 valid documents are processed.
The loader does not resolve `$ref` targets or access the network.

Current route extraction covers Go `net/http.ServeMux` registrations and the
TypeScript Express forms supported by the source analyzers. Unsupported
frameworks and dynamic route construction cannot be proven complete. Schema
comparison requires source-side request/response schema extraction and remains
future work; API-01 must stay in progress until that capability is implemented
along with its source-to-evaluation PASS, FAIL, and UNKNOWN tests.

Policy authors can evaluate the policy using the standard workflow:

```sh
codepolicy test . --policy ./policies/reference/api
```

See [support scope](../../../docs/support-scope.md#api-contracts-i18) for the
current analyzer boundaries.

## API-02: Prohibit undeclared API endpoints

API-02 fails when an exact extracted server route has no matching OpenAPI
method/path pair. Dynamic method or path expressions remain UNKNOWN. A declared
contract endpoint without an extracted source route is outside this policy's
directional check; API-01 reports that case as UNKNOWN because route extraction
may not cover every framework.

## API-04: Require the declared error response format

API-04 compares statically recognized source error responses with the matched
OpenAPI operation's applicable error response media type. It recognizes Go
`net/http.Error` and `net/http.NotFound` as `text/plain`, and Express
`Response.status(4xx/5xx).json(value)` as `application/json`. Exact status,
`4XX`/`5XX`, and `default` response entries are considered. Missing or
mismatched declared formats are FAIL. Multiple applicable formats, dynamic
status values, and routes without a recognized error response are UNKNOWN.

The current implementation checks the media type and status selection. It does
not prove that every runtime error branch was extracted or validate the error
payload against the OpenAPI schema. Unsupported error helpers and response
frameworks remain outside the analyzed subset.

## API-05: Require API input validation

API-05 applies when a matched OpenAPI operation declares a request schema and
the source route has a statically extracted request schema. It requires the
route handler to make a direct, resolved call to a function classified with
`api_input_validator: "true"`. A missing classified validator is FAIL. An
unresolved source request schema, an unclassified local helper call, an
unmatched route, or incomplete call-graph coverage is UNKNOWN.

Example classification:

```json
{
  "version": "1",
  "classifications": [
    {
      "selector": { "kind": "function", "name": "ValidateRequest" },
      "values": { "api_input_validator": "true" }
    }
  ]
}
```

The classification is an owner assertion that the function validates API input.
The current policy verifies the direct call from the route handler; it does not
prove that the decoded request value is passed into the validator or that every
field is checked. Indirect validators remain UNKNOWN.

## API-06: Prohibit deprecated API calls

API-06 fails on an exact call to a function classified with
`deprecated_api: "true"`. Possible dispatch to a classified deprecated
function is UNKNOWN. The policy requires complete call-graph coverage; dynamic,
external, and unsupported call patterns that make coverage partial remain
UNKNOWN.

Example classification:

```json
{
  "version": "1",
  "classifications": [
    {
      "selector": { "kind": "function", "name": "LegacyAPI" },
      "values": { "deprecated_api": "true" }
    }
  ]
}
```

The analyzer does not infer deprecation from language-specific documentation
annotations. Project owners classify deprecated functions explicitly, and the
same Rego policy applies to Go and TypeScript models.

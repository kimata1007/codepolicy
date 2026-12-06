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

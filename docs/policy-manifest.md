# Policy Manifest

A policy consists of a YAML manifest and a Rego module with the same file
basename in one directory. For example, `ARCH-01.yaml` is paired with
`ARCH-01.rego`. `internal/manifest.LoadDirectory` reads one directory level,
validates the pair, rejects duplicate policy IDs, and returns policies in ID
order.

```yaml
id: ARCH-01
title: Domain dependency boundary
query: data.codepolicy.architecture.domain_boundary.result
model_version: "0.1"
requires:
  - feature: dependencies
    scope: repository
    coverage: complete
  - feature: classifications
    scope: dependency_endpoints
    coverage: complete
```

`id`, `title`, `query`, `model_version`, and `requires` are required. The query
must be a static `data.*` reference. A requirement must use a System Model
feature and scope, and v1 requires complete coverage. Duplicate requirements,
unknown YAML fields, duplicate YAML keys, multiple YAML documents, and a model
version mismatch are errors.

`scope_id` may be supplied to select one non-repository scope instance. When it
is omitted for a non-repository scope, the requirement applies to all instances
of that feature and scope. Repository requirements must not set `scope_id`.
This makes the manifest capable of expressing both the all-endpoints example
in the evaluation contract and a specific endpoint requirement.

The implementation plan uses two-digit identifiers such as `ARCH-01`, while
the evaluation contract's illustrative manifest uses `ARCH-001`. The loader
accepts both two- and three-digit suffixes; the 79 identifiers in the
implementation plan remain the required catalog.

For bounded loading, a manifest is limited to 1 MiB, a Rego module to 1 MiB,
and a directory to 1,000 policies. The loader requires regular files and does
not follow symlinks for the manifest or module files. This loader validates
metadata and pairs files; Rego compilation and evaluation are handled by the
Policy Evaluator work item.

# Project classifications

Project classifications add repository-specific meaning to System Model nodes
without embedding policy IDs in the analyzers. This configuration is JSON; the
Policy Manifest uses its separately versioned YAML format.

```json
{
  "version": "1",
  "classifications": [
    {
      "selector": {
        "kind": "package",
        "name": "example.com/app/internal/domain"
      },
      "values": {
        "layer": "domain",
        "component": "orders"
      }
    },
    {
      "selector": {
        "kind": "function",
        "name": "Authorize"
      },
      "values": {
        "role": "authorization"
      }
    }
  ]
}
```

Selectors support exact `id`, `kind`, `name`, and source-relative `path`
matches. All supplied fields must match, and every declaration must select
exactly one node. Add fields when a name is ambiguous. Classification values
are written to the node's `attributes.codepolicy` object and recorded as
`classification.declared` facts with declared provenance and evidence.

Classification keys are single-valued per node. Repeating the same value is
idempotent; conflicting values, including values that disagree with existing
model attributes, are configuration errors. A missing target is also an error,
so a stale classification cannot be silently ignored.

The classifier returns a new model and does not mutate its input. Classification
does not imply that an analyzer-derived fact exists; policies must still check
the relevant feature coverage and diagnostics before treating missing facts as
absence.

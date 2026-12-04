# Architecture reference policies

This directory contains the first four structural reference policies from
implementation item I17. Load this directory with `codepolicy test --policy-dir`
and supply project classifications with `--classifications` when the rules need
layer, role, or dependency labels.

The current subset is:

| ID | Rule |
| --- | --- |
| ARCH-01 | Domain packages cannot depend on persistence or infrastructure layers. |
| ARCH-02 | Handler functions cannot call repository functions directly. |
| ARCH-03 | Classified handler functions must directly call a classified use case. |
| ARCH-09 | A dependency classified with `policy: forbidden` is rejected. |

`classifications.example.json` shows the expected classification keys. Missing
target classifications and unresolved calls produce UNKNOWN where a decision
depends on them. The remaining ARCH policies and source-based end-to-end
fixtures are still in progress; these initial cases currently test Rego
evaluation against validated model fixtures.

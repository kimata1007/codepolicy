# Architecture reference policies

This directory contains all nine structural reference policies from
implementation item I17. Load this directory with `codepolicy test --policy-dir`
and supply project classifications with `--classifications` when the rules need
layer, role, or dependency labels.

The current subset is:

| ID | Rule |
| --- | --- |
| ARCH-01 | Domain packages cannot depend on persistence or infrastructure layers. |
| ARCH-02 | Handler functions cannot call repository functions directly. |
| ARCH-03 | Classified handler functions must directly call a classified use case. |
| ARCH-04 | Domain packages cannot perform network communication. |
| ARCH-05 | Domain packages cannot perform file operations. |
| ARCH-06 | External features are reached through a classified interface. |
| ARCH-07 | Packages cannot import Go `internal` packages outside their visibility boundary. |
| ARCH-08 | Packages classified as side-effect-free cannot perform modeled side effects. |
| ARCH-09 | A dependency classified with `policy: forbidden` is rejected. |

`classifications.example.json` shows the expected classification keys. Missing
target classifications and unresolved calls produce UNKNOWN where a decision
depends on them. The evaluator tests cover PASS, FAIL, and UNKNOWN model cases
for every policy listed above. Source-based end-to-end fixtures cover
PASS/FAIL/UNKNOWN for all nine ARCH policies. ARCH-06 requires the project to
classify the caller with `required_interface` set to the interface name and
direct external targets with the same `external_feature` value. Go interface
dispatch and TypeScript calls through a named interface type are recognized;
unresolved dynamic calls remain UNKNOWN.

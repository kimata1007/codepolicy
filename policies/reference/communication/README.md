# Component communication policies

COM-01 rejects requests to components listed in the source function's
`forbidden_destinations` classification. COM-02 allows requests only to
components listed in `allowed_destinations`. In both policies, mark governed
source functions with `communication_governed: "true"` and classify each
recognized request operation with its `destination_component`. The destination
list is comma-separated without spaces. Missing or unresolved destinations
produce UNKNOWN for governed requests.

COM-08 prohibits outbound requests from a function classified with
`external_communication_forbidden: "true"`. Classify each request operation's
`destination_type` as `external` or `internal`. An unclassified destination
produces UNKNOWN; this policy does not infer whether a hostname is an internal
service. Unresolved calls in a restricted function also produce UNKNOWN.

`COM-04` checks exact calls between functions classified with `component` and
fails when those calls create a cycle across components. Unclassified internal
call endpoints produce UNKNOWN. External library calls are not component
dependencies.

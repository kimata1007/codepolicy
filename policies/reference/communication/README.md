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

`COM-05` checks whether a function classified with
`communication_governed: "true"` can reach a helper that issues a request to a
component in that function's `forbidden_destinations` list. Classify the
request operation with `destination_component`. Unresolved calls, requests, or
destinations on a reachable path produce UNKNOWN.

`COM-06` checks requests reachable from functions classified with
`required_external_client`. Classify the function that performs the request
with `external_client`; a different client produces FAIL and a missing client
classification produces UNKNOWN. This checks static call paths and does not
prove which client is selected through runtime configuration or reflection.

`COM-07` checks exact calls between functions classified with `component`. Add
the target API identifier to the caller's comma-separated
`allowed_component_apis` and classify the target function with the matching
`component_api` identifier. A known cross-component call to another API fails;
missing component or API information produces UNKNOWN. External library calls
are excluded.

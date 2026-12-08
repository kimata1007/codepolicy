# Component communication policies

COM-08 prohibits outbound requests from a function classified with
`external_communication_forbidden: "true"`. Classify each request operation's
`destination_type` as `external` or `internal`. An unclassified destination
produces UNKNOWN; this policy does not infer whether a hostname is an internal
service. Unresolved calls in a restricted function also produce UNKNOWN.

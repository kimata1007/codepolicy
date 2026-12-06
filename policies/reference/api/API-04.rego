package codepolicy.api.api04

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := array.concat(missing_error_contracts, mismatched_error_formats)

missing_error_contracts := [finding |
	some route_fact in input.facts
	route_fact.kind == "api.route"
	route := input.nodes[route_fact.subject]
	route_attributes := object.get(route.attributes, "codepolicy", {})
	some error_response in object.get(route_attributes, "error_responses", [])
	object.get(error_response, "status_resolution", "") == "exact"
	object.get(error_response, "response_format_resolution", "") == "exact"
	status := object.get(error_response, "status", 0)
	response_format := object.get(error_response, "response_format", "")
	some contract_fact in input.facts
	contract_fact.kind == "api.contract"
	contract := input.nodes[contract_fact.subject]
	contract_attributes := object.get(contract.attributes, "codepolicy", {})
	object.get(contract_attributes, "method", "") == object.get(route_attributes, "method", "")
	object.get(contract_attributes, "path", "") == object.get(route_attributes, "path", "")
	contract_media_types := {media_type |
		some entry in object.get(contract_attributes, "response_media_types", [])
		response_status_matches(object.get(entry, "status", ""), status)
		media_type := object.get(entry, "media_type", "")
		media_type != ""
	}
	count(contract_media_types) == 0
	finding := {
		"message": sprintf("error response status %v has no applicable OpenAPI error format for %s", [status, response_format]),
		"subject": route.id,
		"related": [contract.id],
		"evidence": array.concat(array.concat(contract_fact.evidence_ids, route_fact.evidence_ids), object.get(error_response, "evidence", [])),
	}
]

mismatched_error_formats := [finding |
	some route_fact in input.facts
	route_fact.kind == "api.route"
	route := input.nodes[route_fact.subject]
	route_attributes := object.get(route.attributes, "codepolicy", {})
	some error_response in object.get(route_attributes, "error_responses", [])
	object.get(error_response, "status_resolution", "") == "exact"
	object.get(error_response, "response_format_resolution", "") == "exact"
	status := object.get(error_response, "status", 0)
	response_format := object.get(error_response, "response_format", "")
	some contract_fact in input.facts
	contract_fact.kind == "api.contract"
	contract := input.nodes[contract_fact.subject]
	contract_attributes := object.get(contract.attributes, "codepolicy", {})
	object.get(contract_attributes, "method", "") == object.get(route_attributes, "method", "")
	object.get(contract_attributes, "path", "") == object.get(route_attributes, "path", "")
	contract_media_types := {media_type |
		some entry in object.get(contract_attributes, "response_media_types", [])
		response_status_matches(object.get(entry, "status", ""), status)
		media_type := object.get(entry, "media_type", "")
		media_type != ""
	}
	count(contract_media_types) == 1
	not contract_media_types[response_format]
	finding := {
		"message": sprintf("error response status %v emits %s but the OpenAPI contract declares %v", [status, response_format, contract_media_types]),
		"subject": route.id,
		"related": [contract.id],
		"evidence": array.concat(array.concat(contract_fact.evidence_ids, route_fact.evidence_ids), object.get(error_response, "evidence", [])),
	}
]

unobserved_error_routes := [finding |
	some route_fact in input.facts
	route_fact.kind == "api.route"
	route := input.nodes[route_fact.subject]
	route_attributes := object.get(route.attributes, "codepolicy", {})
	object.get(route_attributes, "error_response_resolution", "") != "exact"
	finding := {
		"message": "API error response format cannot be checked",
		"subject": route.id,
		"reason": "no supported error response operation with an exact status and format was extracted",
		"evidence": route_fact.evidence_ids,
	}
]

unresolved_error_responses := array.concat(unresolved_error_statuses, unresolved_error_formats)

unresolved_error_statuses := [finding |
	some route_fact in input.facts
	route_fact.kind == "api.route"
	route := input.nodes[route_fact.subject]
	route_attributes := object.get(route.attributes, "codepolicy", {})
	some error_response in object.get(route_attributes, "error_responses", [])
	object.get(error_response, "status_resolution", "") != "exact"
	finding := {
		"message": "API error response status is unresolved",
		"subject": route.id,
		"reason": "the source error response status is not statically known",
		"evidence": array.concat(route_fact.evidence_ids, object.get(error_response, "evidence", [])),
	}
]

unresolved_error_formats := [finding |
	some route_fact in input.facts
	route_fact.kind == "api.route"
	route := input.nodes[route_fact.subject]
	route_attributes := object.get(route.attributes, "codepolicy", {})
	some error_response in object.get(route_attributes, "error_responses", [])
	object.get(error_response, "response_format_resolution", "") != "exact"
	finding := {
		"message": "API error response format is unresolved",
		"subject": route.id,
		"reason": "the source error response media type is not statically known",
		"evidence": array.concat(route_fact.evidence_ids, object.get(error_response, "evidence", [])),
	}
]

ambiguous_error_contracts := [finding |
	some route_fact in input.facts
	route_fact.kind == "api.route"
	route := input.nodes[route_fact.subject]
	route_attributes := object.get(route.attributes, "codepolicy", {})
	some error_response in object.get(route_attributes, "error_responses", [])
	object.get(error_response, "status_resolution", "") == "exact"
	status := object.get(error_response, "status", 0)
	some contract_fact in input.facts
	contract_fact.kind == "api.contract"
	contract := input.nodes[contract_fact.subject]
	contract_attributes := object.get(contract.attributes, "codepolicy", {})
	object.get(contract_attributes, "method", "") == object.get(route_attributes, "method", "")
	object.get(contract_attributes, "path", "") == object.get(route_attributes, "path", "")
	contract_media_types := {media_type |
		some entry in object.get(contract_attributes, "response_media_types", [])
		response_status_matches(object.get(entry, "status", ""), status)
		media_type := object.get(entry, "media_type", "")
		media_type != ""
	}
	count(contract_media_types) > 1
	finding := {
		"message": "API error response contract has multiple applicable media types",
		"subject": route.id,
		"related": [contract.id],
		"reason": "the applicable exact, status-range, or default contract media type is ambiguous",
		"evidence": array.concat(contract_fact.evidence_ids, route_fact.evidence_ids),
	}
]

unmatched_routes := [finding |
	some route_fact in input.facts
	route_fact.kind == "api.route"
	route := input.nodes[route_fact.subject]
	route_attributes := object.get(route.attributes, "codepolicy", {})
	some error_response in object.get(route_attributes, "error_responses", [])
	object.get(error_response, "status_resolution", "") == "exact"
	not has_contract(object.get(route_attributes, "method", ""), object.get(route_attributes, "path", ""))
	finding := {
		"message": "API error response has no matching OpenAPI operation",
		"subject": route.id,
		"reason": "the route cannot be checked against a declared error media type",
		"evidence": array.concat(route_fact.evidence_ids, object.get(error_response, "evidence", [])),
	}
]


unknowns := array.concat(array.concat(array.concat(unobserved_error_routes, unresolved_error_responses), ambiguous_error_contracts), unmatched_routes)

response_status_matches(contract_status, source_status) if {
	contract_status == sprintf("%v", [source_status])
}

response_status_matches(contract_status, source_status) if {
	contract_status == "default"
}

response_status_matches(contract_status, source_status) if {
	contract_status == "4XX"
	source_status >= 400
	source_status < 500
}

response_status_matches(contract_status, source_status) if {
	contract_status == "5XX"
	source_status >= 500
	source_status < 600
}

has_contract(method, path) if {
	some fact in input.facts
	fact.kind == "api.contract"
	contract := input.nodes[fact.subject]
	attributes := object.get(contract.attributes, "codepolicy", {})
	object.get(attributes, "method", "") == method
	object.get(attributes, "path", "") == path
}

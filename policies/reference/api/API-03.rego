package codepolicy.api.api03

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some contract_fact in input.facts
	contract_fact.kind == "api.contract"
	contract := input.nodes[contract_fact.subject]
	contract_attributes := object.get(contract.attributes, "codepolicy", {})
	method := object.get(contract_attributes, "method", "")
	path := object.get(contract_attributes, "path", "")
	some route_fact in input.facts
	route_fact.kind == "api.route"
	route := input.nodes[route_fact.subject]
	route_attributes := object.get(route.attributes, "codepolicy", {})
	object.get(route_attributes, "resolution", object.get(route_attributes, "request_resolution", "")) == "exact"
	object.get(route_attributes, "method", "") == method
	object.get(route_attributes, "path", "") == path
	object.get(route_attributes, "response_format_resolution", "") == "exact"
	response_format := object.get(route_attributes, "response_format", "")
	response_format != ""
	response_media_types := {media_type |
		some entry in object.get(contract_attributes, "response_media_types", [])
		media_type := object.get(entry, "media_type", "")
		media_type != ""
	}
	count(response_media_types) == 1
	not response_media_types[response_format]
	finding := {
		"message": "handler response format does not match the OpenAPI contract",
		"subject": route.id,
		"related": [contract.id],
		"reason": sprintf("handler emits %s but the contract declares %v", [response_format, response_media_types]),
		"evidence": array.concat(array.concat(contract_fact.evidence_ids, route_fact.evidence_ids), object.get(route_attributes, "response_format_evidence", [])),
	}
]

unresolved_routes := [finding |
	some route_fact in input.facts
	route_fact.kind == "api.route"
	route := input.nodes[route_fact.subject]
	route_attributes := object.get(route.attributes, "codepolicy", {})
	object.get(route_attributes, "resolution", object.get(route_attributes, "request_resolution", "")) != "exact"
	finding := {
		"message": "API response format cannot be checked",
		"subject": route.id,
		"reason": "route method or path is unresolved",
		"evidence": route_fact.evidence_ids,
	}
]

unresolved_contract_formats := array.concat(unresolved_handler_formats, ambiguous_contract_formats)

unresolved_handler_formats := [finding |
	some contract_fact in input.facts
	contract_fact.kind == "api.contract"
	contract := input.nodes[contract_fact.subject]
	contract_attributes := object.get(contract.attributes, "codepolicy", {})
	method := object.get(contract_attributes, "method", "")
	path := object.get(contract_attributes, "path", "")
	some route_fact in input.facts
	route_fact.kind == "api.route"
	route := input.nodes[route_fact.subject]
	route_attributes := object.get(route.attributes, "codepolicy", {})
	object.get(route_attributes, "resolution", object.get(route_attributes, "request_resolution", "")) == "exact"
	object.get(route_attributes, "method", "") == method
	object.get(route_attributes, "path", "") == path
	object.get(route_attributes, "response_format_resolution", "") != "exact"
	finding := {
		"message": "API response format consistency cannot be proven",
		"subject": route.id,
		"related": [contract.id],
		"reason": "the handler response format is unresolved",
		"evidence": array.concat(array.concat(contract_fact.evidence_ids, route_fact.evidence_ids), object.get(route_attributes, "response_format_evidence", [])),
	}
]

ambiguous_contract_formats := [finding |
	some contract_fact in input.facts
	contract_fact.kind == "api.contract"
	contract := input.nodes[contract_fact.subject]
	contract_attributes := object.get(contract.attributes, "codepolicy", {})
	method := object.get(contract_attributes, "method", "")
	path := object.get(contract_attributes, "path", "")
	some route_fact in input.facts
	route_fact.kind == "api.route"
	route := input.nodes[route_fact.subject]
	route_attributes := object.get(route.attributes, "codepolicy", {})
	object.get(route_attributes, "resolution", object.get(route_attributes, "request_resolution", "")) == "exact"
	object.get(route_attributes, "method", "") == method
	object.get(route_attributes, "path", "") == path
	response_media_types := {media_type |
		some entry in object.get(contract_attributes, "response_media_types", [])
		media_type := object.get(entry, "media_type", "")
		media_type != ""
	}
	count(response_media_types) != 1
	finding := {
		"message": "API response format consistency cannot be proven",
		"subject": route.id,
		"related": [contract.id],
		"reason": "the contract has no response media type with a schema or declares multiple media types",
		"evidence": array.concat(contract_fact.evidence_ids, route_fact.evidence_ids),
	}
]

unmatched_routes := [finding |
	some route_fact in input.facts
	route_fact.kind == "api.route"
	route := input.nodes[route_fact.subject]
	route_attributes := object.get(route.attributes, "codepolicy", {})
	object.get(route_attributes, "resolution", object.get(route_attributes, "request_resolution", "")) == "exact"
	not has_contract(object.get(route_attributes, "method", ""), object.get(route_attributes, "path", ""))
	finding := {
		"message": "API response format has no matching OpenAPI contract",
		"subject": route.id,
		"reason": "the route cannot be checked against a declared response media type",
		"evidence": route_fact.evidence_ids,
	}
]

unmatched_contracts := [finding |
	some contract_fact in input.facts
	contract_fact.kind == "api.contract"
	contract := input.nodes[contract_fact.subject]
	attributes := object.get(contract.attributes, "codepolicy", {})
	not has_route(object.get(attributes, "method", ""), object.get(attributes, "path", ""))
	finding := {
		"message": "OpenAPI response format has no extracted route",
		"subject": contract.id,
		"reason": "the repository route catalog may not cover the framework or source file",
		"evidence": contract_fact.evidence_ids,
	}
]

has_route(method, path) if {
	some fact in input.facts
	fact.kind == "api.route"
	route := input.nodes[fact.subject]
	attributes := object.get(route.attributes, "codepolicy", {})
	object.get(attributes, "resolution", object.get(attributes, "request_resolution", "")) == "exact"
	object.get(attributes, "method", "") == method
	object.get(attributes, "path", "") == path
}

unknowns := array.concat(array.concat(array.concat(unresolved_routes, unresolved_contract_formats), unmatched_routes), unmatched_contracts)

has_contract(method, path) if {
	some fact in input.facts
	fact.kind == "api.contract"
	contract := input.nodes[fact.subject]
	attributes := object.get(contract.attributes, "codepolicy", {})
	object.get(attributes, "method", "") == method
	object.get(attributes, "path", "") == path
}

package codepolicy.api.api05

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some contract_fact in input.facts
	contract_fact.kind == "api.contract"
	contract := input.nodes[contract_fact.subject]
	contract_attributes := object.get(contract.attributes, "codepolicy", {})
	object.get(contract_attributes, "request_schema_present", false) == true
	some route_fact in input.facts
	route_fact.kind == "api.route"
	route := input.nodes[route_fact.subject]
	route_attributes := object.get(route.attributes, "codepolicy", {})
	object.get(route_attributes, "resolution", object.get(route_attributes, "request_resolution", "")) == "exact"
	object.get(route_attributes, "method", "") == object.get(contract_attributes, "method", "")
	object.get(route_attributes, "path", "") == object.get(contract_attributes, "path", "")
	object.get(route_attributes, "request_schema_resolution", "") == "exact"
	some handler_id in route_fact.related
	not has_direct_validator_call(handler_id)
	not has_unclassified_local_call(handler_id)
	finding := {
		"message": "API request body reaches a route without a classified input validator",
		"subject": route.id,
		"related": [contract.id, handler_id],
		"evidence": array.concat(contract_fact.evidence_ids, route_fact.evidence_ids),
	}
]

unknowns := array.concat(array.concat(unmatched_contracts, unresolved_request_schemas), unclassified_handler_calls)

unmatched_contracts := [finding |
	some contract_fact in input.facts
	contract_fact.kind == "api.contract"
	contract := input.nodes[contract_fact.subject]
	attributes := object.get(contract.attributes, "codepolicy", {})
	object.get(attributes, "request_schema_present", false) == true
	not has_exact_route(object.get(attributes, "method", ""), object.get(attributes, "path", ""))
	finding := {
		"message": "API input validation cannot be checked for the declared endpoint",
		"subject": contract.id,
		"reason": "the route method or path was not extracted exactly",
		"evidence": contract_fact.evidence_ids,
	}
]

unresolved_request_schemas := [finding |
	some contract_fact in input.facts
	contract_fact.kind == "api.contract"
	contract := input.nodes[contract_fact.subject]
	contract_attributes := object.get(contract.attributes, "codepolicy", {})
	object.get(contract_attributes, "request_schema_present", false) == true
	some route_fact in input.facts
	route_fact.kind == "api.route"
	route := input.nodes[route_fact.subject]
	route_attributes := object.get(route.attributes, "codepolicy", {})
	object.get(route_attributes, "resolution", object.get(route_attributes, "request_resolution", "")) == "exact"
	object.get(route_attributes, "method", "") == object.get(contract_attributes, "method", "")
	object.get(route_attributes, "path", "") == object.get(contract_attributes, "path", "")
	object.get(route_attributes, "request_schema_resolution", "") != "exact"
	finding := {
		"message": "API request schema or decoded body is unresolved",
		"subject": route.id,
		"related": [contract.id],
		"reason": "the handler body schema cannot be compared with a concrete source request type",
		"evidence": array.concat(contract_fact.evidence_ids, route_fact.evidence_ids),
	}
]

unclassified_handler_calls := [finding |
	some contract_fact in input.facts
	contract_fact.kind == "api.contract"
	contract := input.nodes[contract_fact.subject]
	contract_attributes := object.get(contract.attributes, "codepolicy", {})
	object.get(contract_attributes, "request_schema_present", false) == true
	some route_fact in input.facts
	route_fact.kind == "api.route"
	route := input.nodes[route_fact.subject]
	route_attributes := object.get(route.attributes, "codepolicy", {})
	object.get(route_attributes, "resolution", object.get(route_attributes, "request_resolution", "")) == "exact"
	object.get(route_attributes, "method", "") == object.get(contract_attributes, "method", "")
	object.get(route_attributes, "path", "") == object.get(contract_attributes, "path", "")
	object.get(route_attributes, "request_schema_resolution", "") == "exact"
	some handler_id in route_fact.related
	not has_direct_validator_call(handler_id)
	has_unclassified_local_call(handler_id)
	finding := {
		"message": "an unclassified local handler call may perform API input validation",
		"subject": route.id,
		"reason": "classify the validator function or provide a supported direct validation operation",
		"evidence": route_fact.evidence_ids,
	}
]

has_direct_validator_call(handler_id) if {
	some edge in input.edges
	edge.kind == "calls"
	edge.from == handler_id
	edge.certainty == "exact"
	target := input.nodes[edge.to]
	object.get(object.get(target.attributes, "codepolicy", {}), "api_input_validator", "") == "true"
}

has_unclassified_local_call(handler_id) if {
	some edge in input.edges
	edge.kind == "calls"
	edge.from == handler_id
	target := input.nodes[edge.to]
	object.get(object.get(target.attributes, "codepolicy", {}), "api_input_validator", "") != "true"
	object.get(object.get(target.attributes, "go", {}), "external", false) != true
	object.get(object.get(target.attributes, "typescript", {}), "external", false) != true
}

has_exact_route(method, path) if {
	some fact in input.facts
	fact.kind == "api.route"
	route := input.nodes[fact.subject]
	attributes := object.get(route.attributes, "codepolicy", {})
	object.get(attributes, "resolution", object.get(attributes, "request_resolution", "")) == "exact"
	object.get(attributes, "method", "") == method
	object.get(attributes, "path", "") == path
}

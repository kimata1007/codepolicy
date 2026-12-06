package codepolicy.api.api01

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := array.concat(route_violations, schema_mismatches)

route_violations := [finding |
	some fact in input.facts
	fact.kind == "api.route"
	route := input.nodes[fact.subject]
	attributes := object.get(route.attributes, "codepolicy", {})
	object.get(attributes, "resolution", object.get(attributes, "request_resolution", "")) == "exact"
	method := object.get(attributes, "method", "")
	path := object.get(attributes, "path", "")
	method != ""
	path != ""
	not has_contract(method, path)
	not contract_scan_is_partial
	finding := {"message": "implemented API route is not declared in an OpenAPI contract", "subject": route.id, "evidence": fact.evidence_ids}
]

unknowns := array.concat(array.concat(unresolved_routes, unmatched_contracts), array.concat(schema_contracts, partial_contract_coverage))

unresolved_routes := [finding |
	some fact in input.facts
	fact.kind == "api.route"
	route := input.nodes[fact.subject]
	attributes := object.get(route.attributes, "codepolicy", {})
	object.get(attributes, "resolution", object.get(attributes, "request_resolution", "")) != "exact"
	finding := {"message": "API route cannot be matched to an OpenAPI contract", "subject": route.id, "reason": "route method or path is unresolved", "evidence": fact.evidence_ids}
]

unmatched_contracts := [finding |
	some fact in input.facts
	fact.kind == "api.contract"
	contract := input.nodes[fact.subject]
	attributes := object.get(contract.attributes, "codepolicy", {})
	method := object.get(attributes, "method", "")
	path := object.get(attributes, "path", "")
	not has_route(method, path)
	finding := {"message": "OpenAPI endpoint implementation cannot be proven", "subject": contract.id, "reason": "the repository route catalog may not cover the framework or source file", "evidence": fact.evidence_ids}
]

schema_contracts := array.concat(request_schema_unknowns, response_schema_unknowns)

request_schema_unknowns := [finding |
	some contract_fact in input.facts
	contract_fact.kind == "api.contract"
	contract := input.nodes[contract_fact.subject]
	contract_attributes := object.get(contract.attributes, "codepolicy", {})
	method := object.get(contract_attributes, "method", "")
	path := object.get(contract_attributes, "path", "")
	object.get(contract_attributes, "request_schema_present", false) == true
	some route_fact in input.facts
	route_fact.kind == "api.route"
	route := input.nodes[route_fact.subject]
	route_attributes := object.get(route.attributes, "codepolicy", {})
	object.get(route_attributes, "resolution", object.get(route_attributes, "request_resolution", "")) == "exact"
	object.get(route_attributes, "method", "") == method
	object.get(route_attributes, "path", "") == path
	not request_schema_supported(contract_attributes, route_attributes)
	finding := {"message": "request schema consistency cannot be proven for this route", "subject": contract.id, "reason": "the handler request schema is absent, unresolved, or unsupported", "evidence": array.concat(contract_fact.evidence_ids, route_fact.evidence_ids)}
]

response_schema_unknowns := [finding |
	some contract_fact in input.facts
	contract_fact.kind == "api.contract"
	contract := input.nodes[contract_fact.subject]
	contract_attributes := object.get(contract.attributes, "codepolicy", {})
	method := object.get(contract_attributes, "method", "")
	path := object.get(contract_attributes, "path", "")
	object.get(contract_attributes, "response_schema_present", false) == true
	some route_fact in input.facts
	route_fact.kind == "api.route"
	route := input.nodes[route_fact.subject]
	route_attributes := object.get(route.attributes, "codepolicy", {})
	object.get(route_attributes, "resolution", object.get(route_attributes, "request_resolution", "")) == "exact"
	object.get(route_attributes, "method", "") == method
	object.get(route_attributes, "path", "") == path
	not response_schema_supported(contract_attributes, route_attributes)
	finding := {"message": "response schema consistency cannot be proven for this route", "subject": contract.id, "reason": "the handler response schema is absent, unresolved, or unsupported", "evidence": array.concat(contract_fact.evidence_ids, route_fact.evidence_ids)}
]

schema_mismatches := array.concat(request_schema_mismatches, response_schema_mismatches)

request_schema_mismatches := [finding |
	some contract_fact in input.facts
	contract_fact.kind == "api.contract"
	contract := input.nodes[contract_fact.subject]
	contract_attributes := object.get(contract.attributes, "codepolicy", {})
	method := object.get(contract_attributes, "method", "")
	path := object.get(contract_attributes, "path", "")
	object.get(contract_attributes, "request_schema_resolution", "") == "exact"
	some route_fact in input.facts
	route_fact.kind == "api.route"
	route := input.nodes[route_fact.subject]
	route_attributes := object.get(route.attributes, "codepolicy", {})
	object.get(route_attributes, "resolution", object.get(route_attributes, "request_resolution", "")) == "exact"
	object.get(route_attributes, "method", "") == method
	object.get(route_attributes, "path", "") == path
	object.get(route_attributes, "request_schema_resolution", "") == "exact"
	object.get(route_attributes, "request_schema", null) != object.get(contract_attributes, "request_schema", null)
	finding := {"message": "handler request schema does not match the OpenAPI contract", "subject": route.id, "related": [contract.id], "evidence": array.concat(array.concat(contract_fact.evidence_ids, route_fact.evidence_ids), object.get(route_attributes, "request_schema_evidence", []))}
]

response_schema_mismatches := [finding |
	some contract_fact in input.facts
	contract_fact.kind == "api.contract"
	contract := input.nodes[contract_fact.subject]
	contract_attributes := object.get(contract.attributes, "codepolicy", {})
	method := object.get(contract_attributes, "method", "")
	path := object.get(contract_attributes, "path", "")
	object.get(contract_attributes, "response_schema_resolution", "") == "exact"
	count(object.get(contract_attributes, "response_schemas", [])) == 1
	some route_fact in input.facts
	route_fact.kind == "api.route"
	route := input.nodes[route_fact.subject]
	route_attributes := object.get(route.attributes, "codepolicy", {})
	object.get(route_attributes, "resolution", object.get(route_attributes, "request_resolution", "")) == "exact"
	object.get(route_attributes, "method", "") == method
	object.get(route_attributes, "path", "") == path
	object.get(route_attributes, "response_schema_resolution", "") == "exact"
	response_schemas := object.get(contract_attributes, "response_schemas", [])
	some contract_schema_entry in response_schemas
	contract_schema := object.get(contract_schema_entry, "schema", null)
	object.get(route_attributes, "response_schema", null) != contract_schema
	finding := {"message": "handler response schema does not match the OpenAPI contract", "subject": route.id, "related": [contract.id], "evidence": array.concat(array.concat(contract_fact.evidence_ids, route_fact.evidence_ids), object.get(route_attributes, "response_schema_evidence", []))}
]

request_schema_supported(contract_attributes, route_attributes) if {
	object.get(contract_attributes, "request_schema_resolution", "") == "exact"
	object.get(route_attributes, "request_schema_resolution", "") == "exact"
}

response_schema_supported(contract_attributes, route_attributes) if {
	object.get(contract_attributes, "response_schema_resolution", "") == "exact"
	count(object.get(contract_attributes, "response_schemas", [])) == 1
	object.get(route_attributes, "response_schema_resolution", "") == "exact"
}

has_contract(method, path) if {
	some fact in input.facts
	fact.kind == "api.contract"
	contract := input.nodes[fact.subject]
	attributes := object.get(contract.attributes, "codepolicy", {})
	object.get(attributes, "method", "") == method
	object.get(attributes, "path", "") == path
}

has_route(method, path) if {
	some fact in input.facts
	fact.kind == "api.route"
	route := input.nodes[fact.subject]
	attributes := object.get(route.attributes, "codepolicy", {})
	object.get(attributes, "resolution", object.get(attributes, "request_resolution", "")) == "exact"
	object.get(attributes, "method", "") == method
	object.get(attributes, "path", "") == path
}


partial_contract_coverage := [finding |
	some diagnostic in input.diagnostics
	diagnostic.feature == "api_contracts"
	startswith(diagnostic.code, "openapi_")
	finding := {"message": "OpenAPI contract coverage is incomplete", "subject": diagnostic.evidence_ids[0], "reason": diagnostic.message, "evidence": diagnostic.evidence_ids}
]

contract_scan_is_partial if {
	some diagnostic in input.diagnostics
	diagnostic.feature == "api_contracts"
	startswith(diagnostic.code, "openapi_")
}

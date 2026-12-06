package codepolicy.api.api01

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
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
	some fact in input.facts
	fact.kind == "api.contract"
	contract := input.nodes[fact.subject]
	attributes := object.get(contract.attributes, "codepolicy", {})
	method := object.get(attributes, "method", "")
	path := object.get(attributes, "path", "")
	has_route(method, path)
	object.get(attributes, "request_schema_present", false) == true
	finding := {"message": "request schema consistency cannot be proven for this route", "subject": contract.id, "reason": "the current source analyzers do not expose a comparable handler request schema", "evidence": fact.evidence_ids}
]

response_schema_unknowns := [finding |
	some fact in input.facts
	fact.kind == "api.contract"
	contract := input.nodes[fact.subject]
	attributes := object.get(contract.attributes, "codepolicy", {})
	method := object.get(attributes, "method", "")
	path := object.get(attributes, "path", "")
	has_route(method, path)
	object.get(attributes, "response_schema_present", false) == true
	finding := {"message": "response schema consistency cannot be proven for this route", "subject": contract.id, "reason": "the current source analyzers do not expose a comparable handler response schema", "evidence": fact.evidence_ids}
]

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

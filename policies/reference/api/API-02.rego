package codepolicy.api.api02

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
	finding := {"message": "implemented API endpoint is not declared in an OpenAPI contract", "subject": route.id, "evidence": fact.evidence_ids}
]

unknowns := [finding |
	some fact in input.facts
	fact.kind == "api.route"
	route := input.nodes[fact.subject]
	attributes := object.get(route.attributes, "codepolicy", {})
	object.get(attributes, "resolution", object.get(attributes, "request_resolution", "")) != "exact"
	finding := {"message": "API endpoint cannot be checked against its contract", "subject": route.id, "reason": "route method or path is unresolved", "evidence": fact.evidence_ids}
]

has_contract(method, path) if {
	some fact in input.facts
	fact.kind == "api.contract"
	contract := input.nodes[fact.subject]
	attributes := object.get(contract.attributes, "codepolicy", {})
	object.get(attributes, "method", "") == method
	object.get(attributes, "path", "") == path
}

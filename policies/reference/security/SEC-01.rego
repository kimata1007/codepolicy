package codepolicy.security.sec01

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some route in input.facts
	route.kind == "api.route"
	route.certainty == "exact"
	some handler_id in route.related
	handler := input.nodes[handler_id]
	object.get(object.get(handler.attributes, "codepolicy", {}), "authentication_required", "") == "true"
	not has_authentication(handler_id)
	not has_unresolved_call(handler_id)
	not call_graph_is_partial
	finding := {"message": "protected API handler does not call an authentication function", "subject": route.subject, "related": [handler_id], "evidence": route.evidence_ids}
]

unknowns := array.concat(array.concat(route_unknowns, unresolved_call_unknowns), partial_call_unknowns)

route_unknowns := [finding |
	some route in input.facts
	route.kind == "api.route"
	some handler_id in route.related
	handler := input.nodes[handler_id]
	object.get(object.get(handler.attributes, "codepolicy", {}), "authentication_required", "") == "true"
	route.certainty != "exact"
	finding := {"message": "protected API route is unresolved", "subject": route.subject, "reason": "the route handler cannot be established", "evidence": route.evidence_ids}
]

unresolved_call_unknowns := [finding |
	some route in input.facts
	route.kind == "api.route"
	some handler_id in route.related
	handler := input.nodes[handler_id]
	object.get(object.get(handler.attributes, "codepolicy", {}), "authentication_required", "") == "true"
	not has_authentication(handler_id)
	has_unresolved_call(handler_id)
	finding := {"message": "authentication coverage for protected handler is incomplete", "subject": handler_id, "reason": "call graph coverage is incomplete", "evidence": handler.evidence_ids}
]

partial_call_unknowns := [finding |
	some route in input.facts
	route.kind == "api.route"
	some handler_id in route.related
	handler := input.nodes[handler_id]
	object.get(object.get(handler.attributes, "codepolicy", {}), "authentication_required", "") == "true"
	not has_authentication(handler_id)
	not has_unresolved_call(handler_id)
	call_graph_is_partial
	finding := {"message": "authentication coverage for protected handler is incomplete", "subject": handler_id, "reason": "repository call graph coverage is partial", "evidence": handler.evidence_ids}
]

has_authentication(handler_id) if {
	some edge in input.edges
	edge.kind == "calls"
	edge.from == handler_id
	edge.certainty == "exact"
	target := input.nodes[edge.to]
	object.get(object.get(target.attributes, "codepolicy", {}), "security_role", "") == "authentication"
}

has_unresolved_call(handler_id) if {
	some fact in input.facts
	fact.kind == "call.unresolved"
	fact.subject == handler_id
}

call_graph_is_partial if {
	some coverage in input.coverage
	coverage.feature == "call_graph"
	coverage.scope == "repository"
	coverage.status != "complete"
}

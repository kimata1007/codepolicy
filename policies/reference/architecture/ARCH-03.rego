package codepolicy.architecture.arch03

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some id, handler in input.nodes
	handler.kind in {"function", "method"}
	handler.attributes.codepolicy.role == "handler"
	not has_uncertain_call(id)
	not calls_use_case(id)
	finding := {"message": "handler does not call a use case", "subject": id, "evidence": handler.evidence_ids}
]

unresolved_unknowns := [finding |
	some id, handler in input.nodes
	handler.kind in {"function", "method"}
	handler.attributes.codepolicy.role == "handler"
	has_unresolved_call(id)
	some fact in input.facts
	fact.kind == "call.unresolved"
	fact.subject == id
	finding := {"message": "handler call target cannot be resolved", "subject": id, "reason": "unresolved call may or may not reach a use case", "evidence": fact.evidence_ids}
]

uncertain_unknowns := [finding |
	some id, handler in input.nodes
	handler.kind in {"function", "method"}
	handler.attributes.codepolicy.role == "handler"
	some edge in input.edges
	edge.kind == "calls"
	edge.from == id
	edge.certainty != "exact"
	target := input.nodes[edge.to]
	(object.get(target.attributes.codepolicy, "role", "") == "" or target.attributes.codepolicy.role == "use_case")
	finding := {"message": "handler call may target a use case", "subject": edge.id, "reason": "call resolution does not prove the use-case path", "evidence": edge.evidence_ids}
]

unknowns := array.concat(unresolved_unknowns, uncertain_unknowns)

has_uncertain_call(handler_id) if {
	has_unresolved_call(handler_id)
}

has_uncertain_call(handler_id) if {
	some edge in input.edges
	edge.kind == "calls"
	edge.from == handler_id
	edge.certainty != "exact"
	target := input.nodes[edge.to]
	(object.get(target.attributes.codepolicy, "role", "") == "" or target.attributes.codepolicy.role == "use_case")
}

has_unresolved_call(handler_id) if {
	some fact in input.facts
	fact.kind == "call.unresolved"
	fact.subject == handler_id
}

calls_use_case(handler_id) if {
	some edge in input.edges
	edge.kind == "calls"
	edge.from == handler_id
	target := input.nodes[edge.to]
	target.attributes.codepolicy.role == "use_case"
	edge.certainty == "exact"
}

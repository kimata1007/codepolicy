package codepolicy.security.sec02

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "authorization_required", "") == "true"
	not has_authorization_before(owner.id, operation.location.start_line)
	not has_unclassified_preceding_call(owner.id, operation.location.start_line)
	not call_graph_is_incomplete
	finding := {"message": "protected data update is not preceded by a classified authorization call", "subject": operation.id, "related": [owner.id], "evidence": fact.evidence_ids}
]

unknowns := array.concat(array.concat(partial_coverage_unknowns, unknown_targets), unresolved_call_unknowns)

partial_coverage_unknowns := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "authorization_required", "") == "true"
	not has_authorization_before(owner.id, operation.location.start_line)
	call_graph_is_incomplete
	finding := {"message": "authorization before data update cannot be established", "subject": operation.id, "reason": "required call or semantic-operation coverage is incomplete", "evidence": fact.evidence_ids}
]

unknown_targets := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "authorization_required", "") == "true"
	not has_authorization_before(owner.id, operation.location.start_line)
	not call_graph_is_incomplete
	some edge in input.edges
	edge.kind == "calls"
	edge.from == owner.id
	edge.certainty == "exact"
	some evidence_id in edge.evidence_ids
	evidence := input.evidence[evidence_id]
	evidence.location.start_line < operation.location.start_line
	target := input.nodes[edge.to]
	object.get(object.get(target.attributes, "codepolicy", {}), "security_role", "") == ""
	finding := {"message": "preceding call target is not classified", "subject": edge.id, "reason": "the call may be the required authorization check", "evidence": edge.evidence_ids}
]

unresolved_call_unknowns := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "authorization_required", "") == "true"
	not has_authorization_before(owner.id, operation.location.start_line)
	some unresolved in input.facts
	unresolved.kind == "call.unresolved"
	unresolved.subject == owner.id
	finding := {"message": "authorization before data update cannot be established", "subject": operation.id, "reason": "a call before the update could not be resolved", "evidence": array.concat(fact.evidence_ids, unresolved.evidence_ids)}
]

has_authorization_before(function_id, update_line) if {
	some edge in input.edges
	edge.kind == "calls"
	edge.from == function_id
	edge.certainty == "exact"
	some evidence_id in edge.evidence_ids
	evidence := input.evidence[evidence_id]
	evidence.location.start_line < update_line
	target := input.nodes[edge.to]
	object.get(object.get(target.attributes, "codepolicy", {}), "security_role", "") == "authorization"
}

call_graph_is_partial if {
	some coverage in input.coverage
	coverage.feature == "call_graph"
	coverage.scope == "repository"
	coverage.status != "complete"
}

semantic_operations_are_incomplete if {
	some coverage in input.coverage
	coverage.feature == "semantic_operations"
	coverage.scope == "repository"
	coverage.status != "complete"
}

call_graph_is_incomplete if call_graph_is_partial

call_graph_is_incomplete if semantic_operations_are_incomplete

has_unclassified_preceding_call(function_id, update_line) if {
	some edge in input.edges
	edge.kind == "calls"
	edge.from == function_id
	edge.certainty == "exact"
	some evidence_id in edge.evidence_ids
	evidence := input.evidence[evidence_id]
	evidence.location.start_line < update_line
	target := input.nodes[edge.to]
	object.get(object.get(target.attributes, "codepolicy", {}), "security_role", "") == ""
}

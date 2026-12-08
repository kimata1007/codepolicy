package codepolicy.security.sec08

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
	object.get(object.get(owner.attributes, "codepolicy", {}), "encryption_required", "") == "true"
	not has_classified_encryption_call(owner.id, operation.location.start_line)
	not has_unclassified_preceding_call(owner.id, operation.location.start_line)
	not required_coverage_is_incomplete
	finding := {"message": "database update has no classified encryption call", "subject": operation.id, "related": [owner.id], "evidence": fact.evidence_ids}
]

unknowns := array.concat(partial_coverage_unknowns, unclassified_targets)

partial_coverage_unknowns := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "encryption_required", "") == "true"
	required_coverage_is_incomplete
	finding := {"message": "required encryption call cannot be established", "subject": operation.id, "reason": "call or semantic-operation coverage is incomplete", "evidence": fact.evidence_ids}
]

unclassified_targets := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "encryption_required", "") == "true"
	not has_classified_encryption_call(owner.id, operation.location.start_line)
	not required_coverage_is_incomplete
	some edge in input.edges
	edge.kind == "calls"
	edge.from == owner.id
	edge.certainty == "exact"
	some evidence_id in edge.evidence_ids
	evidence := input.evidence[evidence_id]
	evidence.location.start_line < operation.location.start_line
	target := input.nodes[edge.to]
	object.get(object.get(target.attributes, "codepolicy", {}), "security_role", "") == ""
	finding := {"message": "preceding call is not classified as encryption", "subject": edge.id, "reason": "the call may be the required encryption operation", "evidence": edge.evidence_ids}
]

has_classified_encryption_call(function_id, update_line) if {
	some edge in input.edges
	edge.kind == "calls"
	edge.from == function_id
	edge.certainty == "exact"
	some evidence_id in edge.evidence_ids
	evidence := input.evidence[evidence_id]
	evidence.location.start_line < update_line
	target := input.nodes[edge.to]
	object.get(object.get(target.attributes, "codepolicy", {}), "security_role", "") == "encryption"
}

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
required_coverage_is_incomplete if {
	some coverage in input.coverage
	coverage.feature == "call_graph"
	coverage.scope == "repository"
	coverage.status != "complete"
}

required_coverage_is_incomplete if {
	some coverage in input.coverage
	coverage.feature == "semantic_operations"
	coverage.scope == "repository"
	coverage.status != "complete"
}

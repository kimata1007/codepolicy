package codepolicy.reliability.rel08

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

termination_operations := [fact |
	some fact in input.facts
	fact.kind == "reliability.panic"
]

violations := [finding |
	some fact in termination_operations
	fact.certainty == "exact"
	operation := input.nodes[fact.subject]
	object.get(object.get(operation.attributes, "codepolicy", {}), "source_scope", "unknown") == "production"
	finding := {"message": "panic-like process termination is used in production code", "subject": operation.id, "evidence": fact.evidence_ids}
]

unknowns := array.concat(unresolved_scope, unresolved_operation)

unresolved_scope := [finding |
	some fact in termination_operations
	operation := input.nodes[fact.subject]
	object.get(object.get(operation.attributes, "codepolicy", {}), "source_scope", "unknown") == "unknown"
	finding := {"message": "panic-like operation scope or resolution cannot be verified", "reason": "the source build scope or operation resolution is incomplete", "subject": operation.id, "evidence": fact.evidence_ids}
]

unresolved_operation := [finding |
	some fact in termination_operations
	fact.certainty != "exact"
	operation := input.nodes[fact.subject]
	finding := {"message": "panic-like operation scope or resolution cannot be verified", "reason": "the source build scope or operation resolution is incomplete", "subject": operation.id, "evidence": fact.evidence_ids}
]

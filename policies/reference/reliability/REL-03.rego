package codepolicy.reliability.rel03

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

cancellable_operations := {"network.request", "database.read", "database.write", "database.query", "process.exec"}

violations := [finding |
	some fact in input.facts
	fact.kind in cancellable_operations
	fact.certainty == "exact"
	operation := input.nodes[fact.subject]
	resolution(operation) == "absent"
	finding := {"message": "operation does not propagate cancellation", "subject": operation.id, "evidence": fact.evidence_ids}
]

unknowns := array.concat(unresolved_operations, unresolved_cancellation)

unresolved_operations := [finding |
	some fact in input.facts
	fact.kind in cancellable_operations
	operation := input.nodes[fact.subject]
	fact.certainty != "exact"
	finding := {"message": "operation cancellation propagation cannot be verified", "reason": "the operation or its cancellation source is unresolved", "subject": operation.id, "evidence": fact.evidence_ids}
]

unresolved_cancellation := [finding |
	some fact in input.facts
	fact.kind in cancellable_operations
	fact.certainty == "exact"
	operation := input.nodes[fact.subject]
	resolution(operation) == "unknown"
	finding := {"message": "operation cancellation propagation cannot be verified", "reason": "the cancellation source is unresolved", "subject": operation.id, "evidence": fact.evidence_ids}
]

resolution(operation) := object.get(object.get(operation.attributes, "codepolicy", {}), "cancellation_resolution", "unknown")

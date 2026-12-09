package codepolicy.reliability.rel06

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

retry_boundaries := [fact |
	some fact in input.facts
	fact.kind == "retry.boundary"
]

violations := [finding |
	some fact in retry_boundaries
	fact.certainty == "exact"
	operation := input.nodes[fact.subject]
	object.get(object.get(operation.attributes, "codepolicy", {}), "retry_limit_resolution", "unknown") == "unbounded"
	finding := {"message": "retry operation has no finite retry limit", "subject": operation.id, "evidence": fact.evidence_ids}
]

unknowns := array.concat(unresolved_boundary, unresolved_limit)

unresolved_boundary := [finding |
	some fact in retry_boundaries
	operation := input.nodes[fact.subject]
	fact.certainty != "exact"
	finding := {"message": "retry limit cannot be verified", "reason": "retry configuration is dynamic or unsupported", "subject": operation.id, "evidence": fact.evidence_ids}
]

unresolved_limit := [finding |
	some fact in retry_boundaries
	operation := input.nodes[fact.subject]
	fact.certainty == "exact"
	object.get(object.get(operation.attributes, "codepolicy", {}), "retry_limit_resolution", "unknown") == "unknown"
	finding := {"message": "retry limit cannot be verified", "reason": "retry configuration is dynamic or unsupported", "subject": operation.id, "evidence": fact.evidence_ids}
]

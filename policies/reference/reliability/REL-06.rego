package codepolicy.reliability.rel06

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

retry_boundaries := [fact |
	some fact in input.facts
	fact.kind == "retry.boundary"
]

retry_loop_edges := array.concat(go_retry_loop_edges, typescript_retry_loop_edges)

go_retry_loop_edges := [edge |
	some edge in input.edges
	edge.kind == "calls"
	object.get(object.get(edge.attributes, "go", {}), "retry_loop_resolution", "") != ""
]

typescript_retry_loop_edges := [edge |
	some edge in input.edges
	edge.kind == "calls"
	object.get(object.get(edge.attributes, "typescript", {}), "retry_loop_resolution", "") != ""
]

violations := array.concat(unbounded_boundaries, unbounded_loops)

unbounded_boundaries := [finding |
	some fact in retry_boundaries
	fact.certainty == "exact"
	operation := input.nodes[fact.subject]
	object.get(object.get(operation.attributes, "codepolicy", {}), "retry_limit_resolution", "unknown") == "unbounded"
	finding := {"message": "retry operation has no finite retry limit", "subject": operation.id, "evidence": fact.evidence_ids}
]

unbounded_loops := [finding |
	some edge in retry_loop_edges
	object.get(object.get(edge.attributes, "go", {}), "retry_loop_resolution", object.get(object.get(edge.attributes, "typescript", {}), "retry_loop_resolution", "")) == "unbounded"
	finding := {"message": "handwritten retry loop has no finite attempt limit", "subject": edge.to, "evidence": edge.evidence_ids}
]

unknowns := array.concat(array.concat(unresolved_boundary, unresolved_limit), unresolved_loops)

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

unresolved_loops := [finding |
	some edge in retry_loop_edges
	object.get(object.get(edge.attributes, "go", {}), "retry_loop_resolution", object.get(object.get(edge.attributes, "typescript", {}), "retry_loop_resolution", "")) == "unknown"
	finding := {"message": "handwritten retry loop limit cannot be verified", "reason": "the error retry pattern has a dynamic or unsupported termination condition", "subject": edge.to, "evidence": edge.evidence_ids}
]

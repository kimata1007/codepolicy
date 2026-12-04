package codepolicy.architecture.arch09

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some edge in input.edges
	edge.kind == "depends_on"
	target := input.nodes[edge.to]
	target.attributes.codepolicy.policy == "forbidden"
	edge.certainty == "exact"
	finding := {"message": "dependency is forbidden by classification", "subject": edge.id, "related": [edge.to], "evidence": edge.evidence_ids}
]

unknowns := [finding |
	some edge in input.edges
	edge.kind == "depends_on"
	target := input.nodes[edge.to]
	target.attributes.codepolicy.policy == "forbidden"
	edge.certainty != "exact"
	finding := {"message": "dependency may reach a forbidden package", "subject": edge.id, "reason": "dependency resolution is not exact", "evidence": edge.evidence_ids}
]

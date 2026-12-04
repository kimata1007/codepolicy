package codepolicy.architecture.arch02

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some edge in input.edges
	edge.kind == "calls"
	source := input.nodes[edge.from]
	target := input.nodes[edge.to]
	source.attributes.codepolicy.role == "handler"
	target.attributes.codepolicy.role == "repository"
	edge.certainty == "exact"
	finding := {"message": "handler calls a repository directly", "subject": edge.id, "related": [edge.from, edge.to], "evidence": edge.evidence_ids}
]

unknowns := [finding |
	some edge in input.edges
	edge.kind == "calls"
	source := input.nodes[edge.from]
	target := input.nodes[edge.to]
	source.attributes.codepolicy.role == "handler"
	(object.get(target.attributes.codepolicy, "role", "") == "" or edge.certainty != "exact")
	finding := {"message": "handler call target role or resolution is incomplete", "subject": edge.id, "reason": "call target role or resolution is unknown", "evidence": edge.evidence_ids}
]

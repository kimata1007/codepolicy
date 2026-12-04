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

unclassified_unknowns := [finding |
	some edge in input.edges
	edge.kind == "calls"
	source := input.nodes[edge.from]
	target := input.nodes[edge.to]
	source.attributes.codepolicy.role == "handler"
		object.get(object.get(target.attributes, "codepolicy", {}), "role", "") == ""
	finding := {"message": "handler call target role is not classified", "subject": edge.id, "reason": "call target role is unknown", "evidence": edge.evidence_ids}
]

resolution_unknowns := [finding |
	some edge in input.edges
	edge.kind == "calls"
	source := input.nodes[edge.from]
	source.attributes.codepolicy.role == "handler"
	edge.certainty != "exact"
	finding := {"message": "handler call resolution is incomplete", "subject": edge.id, "reason": "call resolution is unknown", "evidence": edge.evidence_ids}
]

unknowns := array.concat(unclassified_unknowns, resolution_unknowns)

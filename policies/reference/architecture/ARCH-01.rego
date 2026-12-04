package codepolicy.architecture.arch01

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some edge in input.edges
	edge.kind == "depends_on"
	source := input.nodes[edge.from]
	target := input.nodes[edge.to]
	source.attributes.codepolicy.layer == "domain"
	target.attributes.codepolicy.layer in {"persistence", "infrastructure"}
	edge.certainty == "exact"
	finding := {"message": "domain package depends on a persistence implementation", "subject": edge.id, "related": [edge.to], "evidence": edge.evidence_ids}
]

unknowns := [finding |
	some edge in input.edges
	edge.kind == "depends_on"
	source := input.nodes[edge.from]
	target := input.nodes[edge.to]
	source.attributes.codepolicy.layer == "domain"
	(object.get(target.attributes.codepolicy, "layer", "") == "" or edge.certainty != "exact")
	finding := {"message": "dependency target layer or resolution is incomplete", "subject": edge.id, "reason": "dependency target or resolution is unknown", "evidence": edge.evidence_ids}
]

package codepolicy.architecture.arch07

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

internal_dependencies := [edge |
	some edge in input.edges
	edge.kind == "depends_on"
	target := input.nodes[edge.to]
	contains(target.name, "/internal/")
]

violations := [finding |
	some edge in internal_dependencies
	edge.certainty == "exact"
	source := input.nodes[edge.from]
	target := input.nodes[edge.to]
	boundary := split(target.name, "/internal/")[0]
	source.name != boundary
	not startswith(source.name, sprintf("%s/", [boundary]))
	finding := {"message": "package imports an internal implementation outside its Go visibility boundary", "subject": edge.id, "related": [edge.from, edge.to], "evidence": edge.evidence_ids}
]

unknowns := [finding |
	some edge in internal_dependencies
	edge.certainty != "exact"
	finding := {"message": "internal package dependency is unresolved", "subject": edge.id, "reason": "the import target cannot be verified", "evidence": edge.evidence_ids}
]

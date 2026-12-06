package codepolicy.api.api06

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some edge in input.edges
	edge.kind == "calls"
	edge.certainty == "exact"
	caller := input.nodes[edge.from]
	target := input.nodes[edge.to]
	object.get(object.get(target.attributes, "codepolicy", {}), "deprecated_api", "") == "true"
	finding := {
		"message": sprintf("call uses deprecated API %s", [target.name]),
		"subject": edge.id,
		"related": [caller.id, target.id],
		"evidence": edge.evidence_ids,
	}
]

unknowns := [finding |
	some edge in input.edges
	edge.kind == "calls"
	edge.certainty != "exact"
	target := input.nodes[edge.to]
	object.get(object.get(target.attributes, "codepolicy", {}), "deprecated_api", "") == "true"
	finding := {
		"message": "call to a deprecated API has unresolved dispatch",
		"subject": edge.id,
		"reason": "the call target is possible rather than exact",
		"evidence": edge.evidence_ids,
	}
]

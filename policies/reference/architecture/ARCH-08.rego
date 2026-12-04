package codepolicy.architecture.arch08

import rego.v1

result := {"violations": violations, "unknowns": []}

side_effect_facts := [fact |
	some fact in input.facts
	fact.kind in {
		"database.read", "database.write", "network.request", "network.connect", "network.listen",
		"file.read", "file.write", "file.delete", "process.exec", "cache.read", "cache.write",
		"log.write", "resource.acquire", "resource.release",
	}
]

violations := [finding |
	some fact in side_effect_facts
	some operation_edge in input.edges
	operation_edge.kind == "contains"
	operation_edge.to == fact.subject
	some package_edge in input.edges
	package_edge.kind == "contains"
	package_edge.to == operation_edge.from
	package_node := input.nodes[package_edge.from]
	object.get(object.get(package_node.attributes, "codepolicy", {}), "side_effects", "") == "forbidden"
	finding := {"message": "side effect occurs in a package classified as side-effect-free", "subject": fact.subject, "related": [package_node.id], "evidence": fact.evidence_ids}
]

package codepolicy.architecture.arch04

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

network_facts := [fact |
	some fact in input.facts
	fact.kind in {"network.request", "network.connect", "network.listen"}
]

violations := [finding |
	some fact in network_facts
	domain_owner(fact.subject)
	finding := {"message": "domain package performs network communication", "subject": fact.subject, "evidence": fact.evidence_ids}
]

unknowns := [finding |
	some fact in network_facts
	package_node := operation_owner(fact.subject)
	object.get(object.get(package_node.attributes, "codepolicy", {}), "layer", "") == ""
	finding := {"message": "network operation owner layer is not classified", "subject": fact.subject, "reason": "operation may belong to the domain layer", "evidence": fact.evidence_ids}
]

domain_owner(operation_id) if {
	package_node := operation_owner(operation_id)
	object.get(object.get(package_node.attributes, "codepolicy", {}), "layer", "") == "domain"
}

operation_owner(operation_id) := package_node if {
	some operation_edge in input.edges
	operation_edge.kind == "contains"
	operation_edge.to == operation_id
	some package_edge in input.edges
	package_edge.kind == "contains"
	package_edge.to == operation_edge.from
	package_node := input.nodes[package_edge.from]
}

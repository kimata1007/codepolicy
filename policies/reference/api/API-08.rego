package codepolicy.api.api08

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some interface in required_interfaces
	not types_are_incomplete
	not has_declared_implementation(interface)
	finding := {
		"message": sprintf("required interface %s has no classified implementation", [interface.name]),
		"subject": interface.id,
		"evidence": interface.evidence_ids,
	}
]

unknowns := [finding |
	some interface in required_interfaces
	types_are_incomplete
	finding := {
		"message": sprintf("implementation of required interface %s cannot be established", [interface.name]),
		"subject": interface.id,
		"reason": "repository type analysis is incomplete",
		"evidence": interface.evidence_ids,
	}
]

required_interfaces := [node |
	some node in input.nodes
	node.kind == "interface"
	object.get(object.get(node.attributes, "codepolicy", {}), "api_interface_implementation_required", "") == "true"
]

has_declared_implementation(interface) if {
	interface_attributes := object.get(interface.attributes, "codepolicy", {})
	key := object.get(interface_attributes, "api_interface_key", "")
	key != ""
	some node in input.nodes
	node.kind == "type"
	object.get(object.get(node.attributes, "codepolicy", {}), "implements_api_interface", "") == key
}

types_are_incomplete if {
	some coverage in input.coverage
	coverage.feature == "types"
	coverage.scope == "repository"
	coverage.status != "complete"
}

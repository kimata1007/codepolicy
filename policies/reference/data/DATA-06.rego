package codepolicy.data.data06

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

sensitive_access_facts := {"database.read", "database.write", "cache.read", "cache.write", "file.read", "file.write"}

violations := [finding |
	some fact in input.facts
	fact.kind in sensitive_access_facts
	fact.certainty == "exact"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "sensitive_data_access", "") == "true"
	component_package := package_for_owner(owner)
	object.get(object.get(component_package.attributes, "codepolicy", {}), "component", "") != ""
	object.get(object.get(component_package.attributes, "codepolicy", {}), "sensitive_data_access_allowed", "false") != "true"
	finding := {"message": "sensitive data access occurs outside an allowed component", "subject": operation.id, "related": [owner.id, component_package.id], "evidence": fact.evidence_ids}
]

unknowns := [finding |
	some fact in input.facts
	fact.kind in sensitive_access_facts
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "sensitive_data_access", "") == "true"
	unproven_component_access(fact, owner)
	finding := {"message": "sensitive data access component cannot be determined", "subject": operation.id, "reason": "the operation or its containing package lacks an exact component classification", "evidence": fact.evidence_ids}
]

unproven_component_access(fact, _) if {
	fact.certainty != "exact"
}

unproven_component_access(_, owner) if {
	not has_classified_component(owner)
}

has_classified_component(owner) if {
	component_package := package_for_owner(owner)
	object.get(object.get(component_package.attributes, "codepolicy", {}), "component", "") != ""
}

package_for_owner(owner) := component_package if {
	some package_edge in input.edges
	package_edge.kind == "contains"
	package_edge.to == owner.id
	component_package := input.nodes[package_edge.from]
	component_package.kind == "package"
}

package_for_owner(owner) := component_package if {
	some file_edge in input.edges
	file_edge.kind == "contains"
	file_edge.to == owner.id
	file := input.nodes[file_edge.from]
	file.kind == "file"
	some package_edge in input.edges
	package_edge.kind == "contains"
	package_edge.to == file.id
	component_package := input.nodes[package_edge.from]
	component_package.kind == "package"
}

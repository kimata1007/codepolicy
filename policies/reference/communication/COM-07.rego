package codepolicy.communication.com07

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some edge in input.edges
	edge.kind == "calls"
	edge.certainty == "exact"
	source := input.nodes[edge.from]
	target := input.nodes[edge.to]
	source.kind == "function"
	target.kind == "function"
	not is_external(target)
	source_component := component(source)
	target_component := component(target)
	source_component != ""
	target_component != ""
	source_component != target_component
	api_id := object.get(object.get(target.attributes, "codepolicy", {}), "component_api", "")
	api_id != ""
	allowed := split(object.get(object.get(source.attributes, "codepolicy", {}), "allowed_component_apis", ""), ",")
	not api_id in allowed
	finding := {"message": "cross-component call does not use an API allowed by the caller component", "subject": edge.id, "related": [source.id, target.id], "evidence": edge.evidence_ids}
]

unknowns := array.concat(unclassified_endpoints, array.concat(unclassified_apis, unresolved_calls))

unclassified_endpoints := array.concat(unclassified_sources, unclassified_targets)

unclassified_sources := [finding |
	some edge in input.edges
	edge.kind == "calls"
	edge.certainty == "exact"
	source := input.nodes[edge.from]
	target := input.nodes[edge.to]
	source.kind == "function"
	target.kind == "function"
	not is_external(target)
	component(source) == ""
	finding := {"message": "cross-component API usage cannot be checked", "reason": "classify both functions with their component", "subject": edge.id, "related": [source.id, target.id], "evidence": edge.evidence_ids}
]

unclassified_targets := [finding |
	some edge in input.edges
	edge.kind == "calls"
	edge.certainty == "exact"
	source := input.nodes[edge.from]
	target := input.nodes[edge.to]
	source.kind == "function"
	target.kind == "function"
	not is_external(target)
	component(source) != ""
	component(target) == ""
	finding := {"message": "cross-component API usage cannot be checked", "reason": "classify both functions with their component", "subject": edge.id, "related": [source.id, target.id], "evidence": edge.evidence_ids}
]

unclassified_apis := [finding |
	some edge in input.edges
	edge.kind == "calls"
	edge.certainty == "exact"
	source := input.nodes[edge.from]
	target := input.nodes[edge.to]
	source.kind == "function"
	target.kind == "function"
	not is_external(target)
	component(source) != ""
	component(target) != ""
	component(source) != component(target)
	object.get(object.get(target.attributes, "codepolicy", {}), "component_api", "") == ""
	finding := {"message": "cross-component API usage cannot be checked", "reason": "classify the target function with its component_api identifier", "subject": edge.id, "related": [source.id, target.id], "evidence": edge.evidence_ids}
]

unresolved_calls := [finding |
	some edge in input.edges
	edge.kind == "calls"
	edge.certainty != "exact"
	source := input.nodes[edge.from]
	source.kind == "function"
	component(source) != ""
	finding := {"message": "cross-component API usage cannot be checked", "reason": "the call target is not resolved exactly", "subject": edge.id, "related": [source.id], "evidence": edge.evidence_ids}
]

component(node) := value if {
	value := object.get(object.get(node.attributes, "codepolicy", {}), "component", "")
}

is_external(node) if {
	object.get(object.get(node.attributes, "go", {}), "external", false) == true
}

is_external(node) if {
	object.get(object.get(node.attributes, "typescript", {}), "external", false) == true
}

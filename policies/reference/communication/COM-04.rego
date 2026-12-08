package codepolicy.communication.com04

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some edge in component_call_edges
	edge.source != edge.target
	edge.source in graph.reachable(component_graph, {edge.target})
	finding := {"message": "component dependency participates in a dependency cycle", "subject": edge.call.id, "related": [edge.call.from, edge.call.to], "evidence": edge.call.evidence_ids}
]

unknowns := array.concat(unclassified_calls, uncertain_calls)

unclassified_calls := array.concat(unclassified_source_calls, unclassified_target_calls)

unclassified_source_calls := [finding |
	some edge in input.edges
	edge.kind == "calls"
	source := input.nodes[edge.from]
	target := input.nodes[edge.to]
	source.kind == "function"
	target.kind == "function"
	not is_external(target)
	source_component := component(source)
	source_component == ""
	finding := {"message": "component dependency cannot be checked for cycles", "reason": "classify both functions with their component", "subject": edge.id, "related": [edge.from, edge.to], "evidence": edge.evidence_ids}
]

unclassified_target_calls := [finding |
	some edge in input.edges
	edge.kind == "calls"
	source := input.nodes[edge.from]
	target := input.nodes[edge.to]
	source.kind == "function"
	target.kind == "function"
	not is_external(target)
	target_component := component(target)
	target_component == ""
	finding := {"message": "component dependency cannot be checked for cycles", "reason": "classify both functions with their component", "subject": edge.id, "related": [edge.from, edge.to], "evidence": edge.evidence_ids}
]

uncertain_calls := [finding |
	some edge in input.edges
	edge.kind == "calls"
	edge.certainty != "exact"
	source := input.nodes[edge.from]
	target := input.nodes[edge.to]
	source.kind == "function"
	target.kind == "function"
	not is_external(target)
	component(source) != ""
	finding := {"message": "possible component dependency cannot be checked for cycles", "reason": "the call target is not resolved exactly", "subject": edge.id, "related": [edge.from, edge.to], "evidence": edge.evidence_ids}
]

component_call_edges := [record |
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
	record := {"call": edge, "source": source_component, "target": target_component}
]

component_graph := {source: destinations |
	some edge in component_call_edges
	source := edge.source
	destinations := {candidate.target |
		some candidate in component_call_edges
		candidate.source == source
	}
}

component(node) := value if {
	value := object.get(object.get(node.attributes, "codepolicy", {}), "component", "")
}

is_external(node) if {
	object.get(object.get(node.attributes, "go", {}), "external", false) == true
}

is_external(node) if {
	object.get(object.get(node.attributes, "typescript", {}), "external", false) == true
}

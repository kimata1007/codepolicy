package codepolicy.architecture.arch06

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

bypass_violations := [finding |
	some edge in input.edges
	edge.kind == "calls"
	source := input.nodes[edge.from]
	target := input.nodes[edge.to]
	required := object.get(object.get(source.attributes, "codepolicy", {}), "required_interface", "")
	external_feature := object.get(object.get(target.attributes, "codepolicy", {}), "external_feature", "")
	required != ""
	external_feature == required
	not has_required_interface_dispatch(edge, required)
	finding := {"message": "external feature is called without the required interface dispatch", "subject": edge.id, "related": [edge.from, edge.to], "evidence": edge.evidence_ids}
]

unresolved_unknowns := [finding |
	some fact in input.facts
	fact.kind == "call.unresolved"
	source := input.nodes[fact.subject]
	object.get(object.get(source.attributes, "codepolicy", {}), "required_interface", "") != ""
	finding := {"message": "required interface call target is unresolved", "subject": fact.subject, "reason": "unresolved call may bypass the required interface", "evidence": fact.evidence_ids}
]

unclassified_interface_unknowns := [finding |
	some edge in input.edges
	edge.kind == "calls"
	is_interface_dispatch(edge)
	source := input.nodes[edge.from]
	required := object.get(object.get(source.attributes, "codepolicy", {}), "required_interface", "")
	required != ""
	not has_required_interface_dispatch(edge, required)
	finding := {"message": "interface dispatch target is not classified", "subject": edge.id, "reason": "the interface target cannot be matched to the required port", "evidence": edge.evidence_ids}
]

missing_call_unknowns := [finding |
	some id, source in input.nodes
	source.kind in {"function", "method"}
	object.get(object.get(source.attributes, "codepolicy", {}), "required_interface", "") != ""
	not has_valid_interface_call(id)
	not has_unresolved_call(id)
	call_graph_is_partial
	finding := {"message": "required interface dispatch is not established", "subject": id, "reason": "call graph coverage is partial", "evidence": source.evidence_ids}
]

missing_call_violations := [finding |
	some id, source in input.nodes
	source.kind in {"function", "method"}
	object.get(object.get(source.attributes, "codepolicy", {}), "required_interface", "") != ""
	not has_valid_interface_call(id)
	not has_unresolved_call(id)
	not call_graph_is_partial
	finding := {"message": "function does not use the required interface", "subject": id, "evidence": source.evidence_ids}
]

violations := array.concat(bypass_violations, missing_call_violations)
unknowns := array.concat(array.concat(unresolved_unknowns, unclassified_interface_unknowns), missing_call_unknowns)

has_valid_interface_call(caller_id) if {
	some edge in input.edges
	edge.kind == "calls"
	edge.from == caller_id
	source := input.nodes[edge.from]
	required := object.get(object.get(source.attributes, "codepolicy", {}), "required_interface", "")
	has_required_interface_dispatch(edge, required)
	required != ""
}

is_interface_dispatch(edge) if {
	object.get(object.get(edge.attributes, "go", {}), "call_kind", "") == "interface"
}

is_interface_dispatch(edge) if {
	object.get(object.get(edge.attributes, "typescript", {}), "dispatch_kind", "") == "interface"
}

has_required_interface_dispatch(edge, required) if {
	object.get(object.get(edge.attributes, "go", {}), "call_kind", "") == "interface"
	object.get(object.get(edge.attributes, "go", {}), "interface", "") == required
}

has_required_interface_dispatch(edge, required) if {
	object.get(object.get(edge.attributes, "typescript", {}), "dispatch_kind", "") == "interface"
	object.get(object.get(edge.attributes, "typescript", {}), "interface_name", "") == required
}

has_unresolved_call(caller_id) if {
	some fact in input.facts
	fact.kind == "call.unresolved"
	fact.subject == caller_id
}

call_graph_is_partial if {
	some coverage in input.coverage
	coverage.feature == "call_graph"
	coverage.scope == "repository"
	coverage.status != "complete"
}

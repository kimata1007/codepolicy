package codepolicy.security.sec05

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "external_input_validation_required", "") == "true"
	not has_input_validation_candidate(owner.id, operation.location.start_line)
	not has_unclassified_preceding_call(owner.id, operation.location.start_line)
	finding := {"message": "external input reaches a database update without a classified validation call", "subject": operation.id, "related": [owner.id], "evidence": fact.evidence_ids}
]

unknowns := array.concat(array.concat(partial_coverage_unknowns, unclassified_targets), validation_result_unknowns)

partial_coverage_unknowns := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "external_input_validation_required", "") == "true"
	validation_coverage_is_incomplete
	finding := {"message": "external input validation cannot be established", "subject": operation.id, "reason": "required call, semantic-operation, or control-flow coverage is incomplete", "evidence": fact.evidence_ids}
]

unclassified_targets := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "external_input_validation_required", "") == "true"
	not has_input_validation_candidate(owner.id, operation.location.start_line)
	not validation_coverage_is_incomplete
	some edge in input.edges
	edge.kind == "calls"
	edge.from == owner.id
	edge.certainty == "exact"
	some evidence_id in edge.evidence_ids
	evidence := input.evidence[evidence_id]
	evidence.location.start_line < operation.location.start_line
	target := input.nodes[edge.to]
	object.get(object.get(target.attributes, "codepolicy", {}), "security_role", "") == ""
	finding := {"message": "preceding call target is not classified", "subject": edge.id, "reason": "the call may validate the external input", "evidence": edge.evidence_ids}
]

validation_result_unknowns := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "external_input_validation_required", "") == "true"
	has_input_validation_candidate(owner.id, operation.location.start_line)
	not has_input_validation_success_before(owner.id, operation)
	not validation_coverage_is_incomplete
	finding := {"message": "validation is not proven for the external value used by the update", "subject": operation.id, "reason": "the validation result is unchecked or the same input value is not established", "evidence": fact.evidence_ids}
]

has_input_validation_candidate(function_id, update_line) if {
	some edge in input.edges
	edge.kind == "calls"
	edge.from == function_id
	edge.certainty == "exact"
	some evidence_id in edge.evidence_ids
	evidence := input.evidence[evidence_id]
	evidence.location.start_line < update_line
	target := input.nodes[edge.to]
	object.get(object.get(target.attributes, "codepolicy", {}), "security_role", "") == "input_validator"
}

has_input_validation_success_before(function_id, operation) if {
	some edge in input.edges
	edge.kind == "calls"
	edge.from == function_id
	edge.certainty == "exact"
	some evidence_id in edge.evidence_ids
	evidence := input.evidence[evidence_id]
	evidence.location.start_line < operation.location.start_line
	target := input.nodes[edge.to]
	object.get(object.get(target.attributes, "codepolicy", {}), "security_role", "") == "input_validator"
	call_id := object.get(object.get(edge.attributes, "go", {}), "ssa_operation_id", "")
	call_node := control_flow_node(call_id)
	same_external_parameter_used_by(call_node.id, operation)
	call_has_no_result(call_node.id)
}

has_input_validation_success_before(function_id, operation) if {
	some edge in input.edges
	edge.kind == "calls"
	edge.from == function_id
	edge.certainty == "exact"
	some evidence_id in edge.evidence_ids
	evidence := input.evidence[evidence_id]
	evidence.location.start_line < operation.location.start_line
	target := input.nodes[edge.to]
	object.get(object.get(target.attributes, "codepolicy", {}), "security_role", "") == "input_validator"
	call_id := object.get(object.get(edge.attributes, "go", {}), "ssa_operation_id", "")
	call_node := control_flow_node(call_id)
	operation_id := object.get(object.get(operation.attributes, "codepolicy", {}), "ssa_operation_id", "")
	operation_node := control_flow_node(operation_id)
	same_external_parameter_used_by(call_node.id, operation_node)
	validation_error_check_guards_update(call_node.id, operation_node.id)
}

same_external_parameter_used_by(validation_call_id, operation_node) if {
	some validation_use in input.edges
	validation_use.kind == "flows_to"
	validation_use.to == validation_call_id
	object.get(object.get(validation_use.attributes, "go", {}), "data_flow_kind", "") == "value.use"
	value := input.nodes[validation_use.from]
	object.get(object.get(value.attributes, "go", {}), "value_kind", "") == "parameter"
	some operation_use in input.edges
	operation_use.kind == "flows_to"
	operation_use.to == operation_node.id
	object.get(object.get(operation_use.attributes, "go", {}), "data_flow_kind", "") == "value.use"
	same_parameter_value(value.id, operation_use.from)
}

call_has_no_result(call_node_id) if {
	not has_call_result(call_node_id)
}

has_call_result(call_node_id) if {
	some edge in input.edges
	edge.kind == "flows_to"
	edge.from == call_node_id
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "value.definition"
}

validation_error_check_guards_update(call_node_id, operation_node_id) if {
	some definition in input.edges
	definition.kind == "flows_to"
	definition.from == call_node_id
	object.get(object.get(definition.attributes, "go", {}), "data_flow_kind", "") == "value.definition"
	error_value := input.nodes[definition.to]
	object.get(object.get(error_value.attributes, "go", {}), "type", "") == "error"
	some use in input.edges
	use.kind == "flows_to"
	use.from == error_value.id
	object.get(object.get(use.attributes, "go", {}), "data_flow_kind", "") == "value.use"
	comparison := input.nodes[use.to]
	object.get(object.get(comparison.attributes, "go", {}), "kind", "") == "ssa.BinOp"
	some comparison_result in input.edges
	comparison_result.kind == "flows_to"
	comparison_result.from == comparison.id
	object.get(object.get(comparison_result.attributes, "go", {}), "data_flow_kind", "") == "value.definition"
	some branch_use in input.edges
	branch_use.kind == "flows_to"
	branch_use.from == comparison_result.to
	object.get(object.get(branch_use.attributes, "go", {}), "data_flow_kind", "") == "value.use"
	branch := input.nodes[branch_use.to]
	object.get(object.get(branch.attributes, "go", {}), "kind", "") == "ssa.If"
	some denied in input.edges
	denied.kind == "flows_to"
	denied.from == branch.id
	object.get(object.get(denied.attributes, "go", {}), "control_flow_condition", "") == "error_non_nil"
	object.get(object.get(denied.attributes, "go", {}), "control_flow_kind", "") == "branch.true"
	denied_node := input.nodes[denied.to]
	object.get(object.get(denied_node.attributes, "go", {}), "return", false) == true
	some allowed in input.edges
	allowed.kind == "flows_to"
	allowed.from == branch.id
	object.get(object.get(allowed.attributes, "go", {}), "control_flow_condition", "") == "error_non_nil"
	object.get(object.get(allowed.attributes, "go", {}), "control_flow_kind", "") == "branch.false"
	reachable(allowed.to, operation_node_id)
}

same_parameter_value(from, to) if {
	from == to
}

same_parameter_value(from, to) if {
	dataflow_reaches(from, to)
}

dataflow_reaches(from, to) if {
	reachable_values := graph.reachable(value_merge_graph, {from})
	to in reachable_values
}

value_merge_graph := {source: destinations |
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "value.merge"
	source := edge.from
	destinations := {candidate.to |
		some candidate in input.edges
		candidate.kind == "flows_to"
		object.get(object.get(candidate.attributes, "go", {}), "data_flow_kind", "") == "value.merge"
		candidate.from == source
	}
}

control_flow_node(ssa_id) := node if {
	ssa_id != ""
	some node in input.nodes
	node.kind == "language_specific.go_basic_block"
	node.name == ssa_id
}

reachable(from, to) if {
	reachable_nodes := graph.reachable(control_flow_graph, {from})
	to in reachable_nodes
}

control_flow_graph := {source: destinations |
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "control_flow_kind", "") != ""
	source := edge.from
	destinations := {candidate.to |
		some candidate in input.edges
		candidate.kind == "flows_to"
		object.get(object.get(candidate.attributes, "go", {}), "control_flow_kind", "") != ""
		candidate.from == source
	}
}

call_graph_is_partial if {
	some coverage in input.coverage
	coverage.feature == "call_graph"
	coverage.scope == "repository"
	coverage.status != "complete"
}

semantic_operations_are_incomplete if {
	some coverage in input.coverage
	coverage.feature == "semantic_operations"
	coverage.scope == "repository"
	coverage.status != "complete"
}

control_flow_is_incomplete if {
	some coverage in input.coverage
	coverage.feature == "control_flow"
	coverage.scope == "repository"
	coverage.status != "complete"
}

validation_coverage_is_incomplete if call_graph_is_partial
validation_coverage_is_incomplete if semantic_operations_are_incomplete
validation_coverage_is_incomplete if control_flow_is_incomplete

has_unclassified_preceding_call(function_id, update_line) if {
	some edge in input.edges
	edge.kind == "calls"
	edge.from == function_id
	edge.certainty == "exact"
	some evidence_id in edge.evidence_ids
	evidence := input.evidence[evidence_id]
	evidence.location.start_line < update_line
	target := input.nodes[edge.to]
	object.get(object.get(target.attributes, "codepolicy", {}), "security_role", "") == ""
}

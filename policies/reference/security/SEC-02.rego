package codepolicy.security.sec02

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := array.concat(missing_authorization_violations, authorization_bypass_violations)

missing_authorization_violations := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "authorization_required", "") == "true"
	not has_authorization_candidate(owner.id, operation.location.start_line)
	not has_unclassified_preceding_call(owner.id, operation.location.start_line)
	not call_graph_is_incomplete
	finding := {"message": "protected data update is not preceded by a classified authorization call", "subject": operation.id, "related": [owner.id], "evidence": fact.evidence_ids}
]

authorization_bypass_violations := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "authorization_required", "") == "true"
	has_authorization_candidate(owner.id, operation.location.start_line)
	unauthorized_path_reaches(owner.id, operation)
	finding := {"message": "protected data update is reachable on a path that bypasses classified authorization", "subject": operation.id, "related": [owner.id], "evidence": fact.evidence_ids}
]

unknowns := array.concat(array.concat(partial_coverage_unknowns, unknown_targets), authorization_result_unknowns)

partial_coverage_unknowns := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "authorization_required", "") == "true"
	call_graph_is_incomplete
	finding := {"message": "authorization before data update cannot be established", "subject": operation.id, "reason": "required call or semantic-operation coverage is incomplete", "evidence": fact.evidence_ids}
]

unknown_targets := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "authorization_required", "") == "true"
	not has_authorization_candidate(owner.id, operation.location.start_line)
	not call_graph_is_incomplete
	some edge in input.edges
	edge.kind == "calls"
	edge.from == owner.id
	edge.certainty == "exact"
	some evidence_id in edge.evidence_ids
	evidence := input.evidence[evidence_id]
	evidence.location.start_line < operation.location.start_line
	target := input.nodes[edge.to]
	object.get(object.get(target.attributes, "codepolicy", {}), "security_role", "") == ""
	finding := {"message": "preceding call target is not classified", "subject": edge.id, "reason": "the call may be the required authorization check", "evidence": edge.evidence_ids}
]

authorization_result_unknowns := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "authorization_required", "") == "true"
	has_authorization_candidate(owner.id, operation.location.start_line)
	not has_authorization_success_before(owner.id, operation)
	not call_graph_is_incomplete
	finding := {"message": "authorization call result is not proven to guard the data update", "subject": operation.id, "reason": "the authorization result is unchecked or its successful path cannot be established", "evidence": fact.evidence_ids}
]

unauthorized_path_reaches(function_id, operation) if {
	some entry in input.edges
	entry.kind == "control_flow_entry"
	entry.from == function_id
	operation_block := control_flow_block_for_operation(operation)
	authorization_blocks := {block_id |
		some edge in input.edges
		edge.kind == "calls"
		edge.from == function_id
		edge.certainty == "exact"
		target := input.nodes[edge.to]
		object.get(object.get(target.attributes, "codepolicy", {}), "security_role", "") == "authorization"
		block_id := control_flow_block_for_call(edge)
	}
	count(authorization_blocks) > 0
	remaining_graph := {source: destinations |
		some edge in input.edges
		edge.kind == "flows_to"
		control_flow_edge(edge)
		not edge.from in authorization_blocks
		not edge.to in authorization_blocks
		source := edge.from
		destinations := {candidate.to |
			some candidate in input.edges
			candidate.kind == "flows_to"
			control_flow_edge(candidate)
			candidate.from == source
			not candidate.from in authorization_blocks
			not candidate.to in authorization_blocks
		}
	}
	reachable_nodes := graph.reachable(remaining_graph, {entry.to})
	operation_block in reachable_nodes
}

control_flow_edge(edge) if {
	object.get(object.get(edge.attributes, "go", {}), "control_flow_kind", "") != ""
}

control_flow_edge(edge) if {
	object.get(object.get(edge.attributes, "typescript", {}), "control_flow_kind", "") != ""
}

control_flow_block_for_call(edge) := node.id if {
	block_id := object.get(object.get(edge.attributes, "typescript", {}), "control_flow_block", "")
	block_id != ""
	node := typescript_control_flow_node(block_id)
}

control_flow_block_for_call(edge) := node.id if {
	ssa_id := object.get(object.get(edge.attributes, "go", {}), "ssa_operation_id", "")
	ssa_id != ""
	node := control_flow_node(ssa_id)
}

control_flow_block_for_operation(operation) := node.id if {
	block_id := object.get(object.get(operation.attributes, "codepolicy", {}), "control_flow_block", "")
	block_id != ""
	node := typescript_control_flow_node(block_id)
}

control_flow_block_for_operation(operation) := node.id if {
	ssa_id := object.get(object.get(operation.attributes, "codepolicy", {}), "ssa_operation_id", "")
	ssa_id != ""
	node := control_flow_node(ssa_id)
}

has_authorization_candidate(function_id, update_line) if {
	some edge in input.edges
	edge.kind == "calls"
	edge.from == function_id
	edge.certainty == "exact"
	some evidence_id in edge.evidence_ids
	evidence := input.evidence[evidence_id]
	evidence.location.start_line < update_line
	target := input.nodes[edge.to]
	object.get(object.get(target.attributes, "codepolicy", {}), "security_role", "") == "authorization"
}

has_authorization_success_before(function_id, operation) if {
	some edge in input.edges
	edge.kind == "calls"
	edge.from == function_id
	edge.certainty == "exact"
	some evidence_id in edge.evidence_ids
	evidence := input.evidence[evidence_id]
	evidence.location.start_line < operation.location.start_line
	target := input.nodes[edge.to]
	object.get(object.get(target.attributes, "codepolicy", {}), "security_role", "") == "authorization"
	call_id := object.get(object.get(edge.attributes, "go", {}), "ssa_operation_id", "")
	call_node := control_flow_node(call_id)
	call_has_no_result(call_node.id)
}

has_authorization_success_before(function_id, operation) if {
	some edge in input.edges
	edge.kind == "calls"
	edge.from == function_id
	edge.certainty == "exact"
	some evidence_id in edge.evidence_ids
	evidence := input.evidence[evidence_id]
	evidence.location.start_line < operation.location.start_line
	target := input.nodes[edge.to]
	object.get(object.get(target.attributes, "codepolicy", {}), "security_role", "") == "authorization"
	call_id := object.get(object.get(edge.attributes, "go", {}), "ssa_operation_id", "")
	call_node := control_flow_node(call_id)
	operation_id := object.get(object.get(operation.attributes, "codepolicy", {}), "ssa_operation_id", "")
	operation_node := control_flow_node(operation_id)
	authorization_error_check_guards_update(call_node.id, operation_node.id)
}

has_authorization_success_before(function_id, operation) if {
	some edge in input.edges
	edge.kind == "calls"
	edge.from == function_id
	edge.certainty == "exact"
	target := input.nodes[edge.to]
	object.get(object.get(target.attributes, "codepolicy", {}), "security_role", "") == "authorization"
	call_attributes := object.get(edge.attributes, "typescript", {})
	call_attributes.result_status in {"discarded_void", "awaited_discarded_void"}
	not typescript_control_flow_is_incomplete
	call_node := typescript_control_flow_node(call_attributes.control_flow_block)
	operation_attributes := object.get(operation.attributes, "codepolicy", {})
	operation_node := typescript_control_flow_node(operation_attributes.control_flow_block)
	some entry in input.edges
	entry.kind == "control_flow_entry"
	entry.from == function_id
	typescript_reachable(entry.to, call_node.id)
	typescript_reachable(call_node.id, operation_node.id)
	not reachable_avoiding(entry.to, operation_node.id, call_node.id)
}

typescript_control_flow_is_incomplete if {
	some coverage in input.coverage
	coverage.feature == "control_flow"
	coverage.scope == "repository"
	coverage.status != "complete"
}

typescript_control_flow_node(block_id) := node if {
	block_id != ""
	some node in input.nodes
	node.kind == "operation"
	object.get(object.get(node.attributes, "typescript", {}), "block_id", "") == block_id
}

reachable_avoiding(from, to, excluded) if {
	remaining_graph := {source: destinations |
		some edge in input.edges
		edge.kind == "flows_to"
		edge.from != excluded
		edge.to != excluded
		object.get(object.get(edge.attributes, "typescript", {}), "control_flow_kind", "") != ""
		source := edge.from
		destinations := {candidate.to |
			some candidate in input.edges
			candidate.kind == "flows_to"
			candidate.from == source
			candidate.from != excluded
			candidate.to != excluded
			object.get(object.get(candidate.attributes, "typescript", {}), "control_flow_kind", "") != ""
		}
	}
	reachable_nodes := graph.reachable(remaining_graph, {from})
	to in reachable_nodes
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

authorization_error_check_guards_update(call_node_id, operation_node_id) if {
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

typescript_reachable(from, to) if {
	ts_graph := {source: destinations |
		some edge in input.edges
		edge.kind == "flows_to"
		object.get(object.get(edge.attributes, "typescript", {}), "control_flow_kind", "") != ""
		source := edge.from
		destinations := {candidate.to |
			some candidate in input.edges
			candidate.kind == "flows_to"
			object.get(object.get(candidate.attributes, "typescript", {}), "control_flow_kind", "") != ""
			candidate.from == source
		}
	}
	reachable_nodes := graph.reachable(ts_graph, {from})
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

call_graph_is_incomplete if call_graph_is_partial

call_graph_is_incomplete if semantic_operations_are_incomplete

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

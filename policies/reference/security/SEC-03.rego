package codepolicy.security.sec03

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	operation := input.nodes[fact.subject]
	owner := operation_owner(operation)
	some edge in input.edges
	edge.kind == "calls"
	edge.to == owner.id
	edge.certainty == "exact"
	caller := input.nodes[edge.from]
	object.get(object.get(caller.attributes, "codepolicy", {}), "authorization_required", "") == "true"
	not has_dominating_authorization_call(caller.id, edge)
	not has_unclassified_preceding_call(caller.id, edge)
	not call_graph_is_incomplete
	finding := {"message": "protected data update is reachable without a dominating authorization call in its caller", "subject": operation.id, "related": [caller.id, edge.id], "evidence": edge.evidence_ids}
]

unknowns := array.concat(array.concat(unclassified_paths, unresolved_nested_paths), authorization_success_unknowns)

unclassified_paths := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	operation := input.nodes[fact.subject]
	owner := operation_owner(operation)
	some edge in input.edges
	edge.kind == "calls"
	edge.to == owner.id
	edge.certainty == "exact"
	caller := input.nodes[edge.from]
	object.get(object.get(caller.attributes, "codepolicy", {}), "authorization_required", "") == "true"
	not has_dominating_authorization_call(caller.id, edge)
	has_unclassified_preceding_call(caller.id, edge)
	not call_graph_is_incomplete
	finding := {"message": "an earlier unclassified call may be the required authorization", "reason": "unclassified_authorization_candidate", "subject": edge.id, "related": [caller.id, operation.id], "evidence": edge.evidence_ids}
]

unresolved_nested_paths := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	operation := input.nodes[fact.subject]
	owner := operation_owner(operation)
	some caller in input.nodes
	object.get(object.get(caller.attributes, "codepolicy", {}), "authorization_required", "") == "true"
	function_call_reachable(caller.id, owner.id)
	not direct_call(caller.id, owner.id)
	finding := {"message": "authorization across multiple function-call levels cannot be established", "reason": "nested_interprocedural_path", "subject": operation.id, "related": [caller.id, owner.id], "evidence": fact.evidence_ids}
]

authorization_success_unknowns := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	operation := input.nodes[fact.subject]
	owner := operation_owner(operation)
	some edge in input.edges
	edge.kind == "calls"
	edge.to == owner.id
	edge.certainty == "exact"
	caller := input.nodes[edge.from]
	object.get(object.get(caller.attributes, "codepolicy", {}), "authorization_required", "") == "true"
	has_dominating_authorization_call(caller.id, edge)
	not has_authorization_success(caller.id, edge)
	finding := {"message": "the dominating authorization call has an unchecked or unsupported result", "reason": "authorization_success_unproven", "subject": edge.id, "related": [caller.id, operation.id], "evidence": edge.evidence_ids}
]

operation_owner(operation) := owner if {
	some edge in input.edges
	edge.kind == "contains"
	edge.to == operation.id
	owner := input.nodes[edge.from]
}

has_dominating_authorization_call(function_id, protected_call) if {
	some auth_call in input.edges
	auth_call.kind == "calls"
	auth_call.from == function_id
	auth_call.certainty == "exact"
	auth_target := input.nodes[auth_call.to]
	object.get(object.get(auth_target.attributes, "codepolicy", {}), "security_role", "") == "authorization"
	auth_block := control_flow_block_for_call(auth_call)
	protected_block := control_flow_block_for_call(protected_call)
	some entry in input.edges
	entry.kind == "control_flow_entry"
	entry.from == function_id
	reachable(entry.to, auth_block)
	reachable(auth_block, protected_block)
	not reachable_avoiding(entry.to, protected_block, auth_block)
}

has_authorization_success(function_id, protected_call) if {
	some auth_call in input.edges
	auth_call.kind == "calls"
	auth_call.from == function_id
	auth_call.certainty == "exact"
	auth_target := input.nodes[auth_call.to]
	object.get(object.get(auth_target.attributes, "codepolicy", {}), "security_role", "") == "authorization"
	auth_block := control_flow_block_for_call(auth_call)
	protected_block := control_flow_block_for_call(protected_call)
	call := input.nodes[auth_block]
	object.get(object.get(call.attributes, "typescript", {}), "result_status", "") in {"discarded_void", "awaited_discarded_void"}
	some entry in input.edges
	entry.kind == "control_flow_entry"
	entry.from == function_id
	reachable(entry.to, auth_block)
	reachable(auth_block, protected_block)
	not reachable_avoiding(entry.to, protected_block, auth_block)
}

has_authorization_success(function_id, protected_call) if {
	some auth_call in input.edges
	auth_call.kind == "calls"
	auth_call.from == function_id
	auth_call.certainty == "exact"
	auth_target := input.nodes[auth_call.to]
	object.get(object.get(auth_target.attributes, "codepolicy", {}), "security_role", "") == "authorization"
	auth_block := control_flow_block_for_call(auth_call)
	protected_block := control_flow_block_for_call(protected_call)
	go_authorization_call_succeeds(auth_block, protected_block)
}

go_authorization_call_succeeds(auth_block, protected_block) if {
	not has_go_call_result(auth_block)
	some entry in input.edges
	entry.kind == "control_flow_entry"
	reachable(entry.to, auth_block)
	reachable(auth_block, protected_block)
	not reachable_avoiding(entry.to, protected_block, auth_block)
}

go_authorization_call_succeeds(auth_block, protected_block) if {
	go_authorization_error_check_guards_call(auth_block, protected_block)
}

has_go_call_result(call_block_id) if {
	some edge in input.edges
	edge.kind == "flows_to"
	edge.from == call_block_id
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "value.definition"
}

go_authorization_error_check_guards_call(call_block_id, protected_block_id) if {
	some definition in input.edges
	definition.kind == "flows_to"
	definition.from == call_block_id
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
	reachable(allowed.to, protected_block_id)
}

has_unclassified_preceding_call(function_id, protected_call) if {
	some evidence_id in protected_call.evidence_ids
	protected_evidence := input.evidence[evidence_id]
	some candidate in input.edges
	candidate.kind == "calls"
	candidate.from == function_id
	candidate.certainty == "exact"
	candidate.id != protected_call.id
	some candidate_evidence_id in candidate.evidence_ids
	candidate_evidence := input.evidence[candidate_evidence_id]
	candidate_evidence.location.start_line < protected_evidence.location.start_line
	target := input.nodes[candidate.to]
	object.get(object.get(target.attributes, "codepolicy", {}), "security_role", "") == ""
}

direct_call(function_id, target_id) if {
	some edge in input.edges
	edge.kind == "calls"
	edge.from == function_id
	edge.to == target_id
	edge.certainty == "exact"
}

function_call_reachable(from, to) if {
	call_graph_data := {source: destinations |
		some edge in input.edges
		edge.kind == "calls"
		edge.certainty == "exact"
		source := edge.from
		destinations := {candidate.to |
			some candidate in input.edges
			candidate.kind == "calls"
			candidate.certainty == "exact"
			candidate.from == source
		}
	}
	reachable_nodes := graph.reachable(call_graph_data, {from})
	to in reachable_nodes
}

call_graph_is_incomplete if {
	some coverage in input.coverage
	coverage.feature == "call_graph"
	coverage.scope == "repository"
	coverage.status != "complete"
}

call_graph_is_incomplete if {
	some coverage in input.coverage
	coverage.feature == "semantic_operations"
	coverage.scope == "repository"
	coverage.status != "complete"
}

control_flow_block_for_call(edge) := node.id if {
	block_id := object.get(object.get(edge.attributes, "typescript", {}), "control_flow_block", "")
	block_id != ""
	node := typescript_control_flow_node(block_id)
}

control_flow_block_for_call(edge) := node.id if {
	ssa_id := object.get(object.get(edge.attributes, "go", {}), "ssa_operation_id", "")
	ssa_id != ""
	node := go_control_flow_node(ssa_id)
}

typescript_control_flow_node(block_id) := node if {
	some node in input.nodes
	node.kind == "operation"
	object.get(object.get(node.attributes, "typescript", {}), "block_id", "") == block_id
}

go_control_flow_node(ssa_id) := node if {
	some node in input.nodes
	node.kind == "language_specific.go_basic_block"
	node.name == ssa_id
}

reachable(from, to) if {
	reachable_nodes := graph.reachable(control_flow_graph, {from})
	to in reachable_nodes
}

reachable_avoiding(from, to, excluded) if {
	remaining_graph := {source: destinations |
		some edge in input.edges
		edge.kind == "flows_to"
		edge.from != excluded
		edge.to != excluded
		control_flow_edge(edge)
		source := edge.from
		destinations := {candidate.to |
			some candidate in input.edges
			candidate.kind == "flows_to"
			candidate.from == source
			candidate.from != excluded
			candidate.to != excluded
			control_flow_edge(candidate)
		}
	}
	reachable_nodes := graph.reachable(remaining_graph, {from})
	to in reachable_nodes
}

control_flow_edge(edge) if {
	object.get(object.get(edge.attributes, "go", {}), "control_flow_kind", "") != ""
}

control_flow_edge(edge) if {
	object.get(object.get(edge.attributes, "typescript", {}), "control_flow_kind", "") != ""
}

control_flow_graph := {source: destinations |
	some edge in input.edges
	edge.kind == "flows_to"
	control_flow_edge(edge)
	source := edge.from
	destinations := {candidate.to |
		some candidate in input.edges
		candidate.kind == "flows_to"
		control_flow_edge(candidate)
		candidate.from == source
	}
}

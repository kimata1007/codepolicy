package codepolicy.security.sec03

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
	object.get(object.get(owner.attributes, "codepolicy", {}), "authorization_required", "") == "true"
	some edge in authorization_calls(owner.id, operation.location.start_line)
	call_id := object.get(object.get(edge.attributes, "go", {}), "ssa_operation_id", "")
	call_node := control_flow_node(call_id)
	operation_id := object.get(object.get(operation.attributes, "codepolicy", {}), "ssa_operation_id", "")
	operation_node := control_flow_node(operation_id)
	authorization_failure_reaches_update(call_node.id, operation_node.id)
	finding := {"message": "authorization failure path can reach a protected data update", "subject": operation.id, "related": [owner.id, edge.to], "evidence": array.concat(fact.evidence_ids, edge.evidence_ids)}
]

unknowns := array.concat(array.concat(partial_coverage_unknowns, missing_authorization_calls), unproven_authorization)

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
	finding := {"message": "authorization bypass cannot be evaluated", "subject": operation.id, "reason": "required call, semantic-operation, or control-flow coverage is incomplete", "evidence": fact.evidence_ids}
]

missing_authorization_calls := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "authorization_required", "") == "true"
	count(authorization_calls(owner.id, operation.location.start_line)) == 0
	not call_graph_is_incomplete
	finding := {"message": "authorization bypass cannot be evaluated", "subject": operation.id, "reason": "no classified authorization call was found before the update", "evidence": fact.evidence_ids}
]

unproven_authorization := [finding |
	some fact in input.facts
	fact.kind == "database.write"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "authorization_required", "") == "true"
	some _ in authorization_calls(owner.id, operation.location.start_line)
	not call_graph_is_incomplete
	not authorization_guard_proven(owner.id, operation)
	not authorization_bypass_exists(owner.id, operation)
	finding := {"message": "authorization outcome cannot be established", "subject": operation.id, "reason": "the authorization result is unchecked or its control-flow path is unresolved", "evidence": fact.evidence_ids}
]

authorization_calls(function_id, update_line) := [edge |
	some edge in input.edges
	edge.kind == "calls"
	edge.from == function_id
	edge.certainty == "exact"
	some evidence_id in edge.evidence_ids
	evidence := input.evidence[evidence_id]
	evidence.location.start_line < update_line
	target := input.nodes[edge.to]
	object.get(object.get(target.attributes, "codepolicy", {}), "security_role", "") == "authorization"
]

authorization_guard_proven(function_id, operation) if {
	some edge in authorization_calls(function_id, operation.location.start_line)
	call_id := object.get(object.get(edge.attributes, "go", {}), "ssa_operation_id", "")
	call_node := control_flow_node(call_id)
	operation_id := object.get(object.get(operation.attributes, "codepolicy", {}), "ssa_operation_id", "")
	operation_node := control_flow_node(operation_id)
	authorization_error_return_guard(call_node.id, operation_node.id)
}

authorization_bypass_exists(function_id, operation) if {
	some edge in authorization_calls(function_id, operation.location.start_line)
	call_id := object.get(object.get(edge.attributes, "go", {}), "ssa_operation_id", "")
	call_node := control_flow_node(call_id)
	operation_id := object.get(object.get(operation.attributes, "codepolicy", {}), "ssa_operation_id", "")
	operation_node := control_flow_node(operation_id)
	authorization_failure_reaches_update(call_node.id, operation_node.id)
}

authorization_failure_reaches_update(call_node_id, operation_node_id) if {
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
	some failed in input.edges
	failed.kind == "flows_to"
	failed.from == branch.id
	object.get(object.get(failed.attributes, "go", {}), "control_flow_condition", "") == "error_non_nil"
	object.get(object.get(failed.attributes, "go", {}), "control_flow_kind", "") == "branch.true"
	reachable(failed.to, operation_node_id)
}

authorization_error_return_guard(call_node_id, operation_node_id) if {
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
	some failed in input.edges
	failed.kind == "flows_to"
	failed.from == branch.id
	object.get(object.get(failed.attributes, "go", {}), "control_flow_condition", "") == "error_non_nil"
	object.get(object.get(failed.attributes, "go", {}), "control_flow_kind", "") == "branch.true"
	failed_node := input.nodes[failed.to]
	object.get(object.get(failed_node.attributes, "go", {}), "return", false) == true
	not reachable(failed.to, operation_node_id)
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

call_graph_is_incomplete if {
	some coverage in input.coverage
	coverage.feature == "control_flow"
	coverage.scope == "repository"
	coverage.status != "complete"
}

package codepolicy.domain.dom07

import rego.v1
import future.keywords.or

result := {"violations": violations, "unknowns": unknowns}

successful_branch_pairs := {["error_nil", "branch.true"], ["error_non_nil", "branch.false"]}

violations := array.concat(missing_approval_check, unguarded_approval_check)

missing_approval_check := [finding |
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "field.store"
	value := input.nodes[edge.from]
	function_id := object.get(object.get(value.attributes, "go", {}), "function_id", "")
	writer := writer_for(function_id)
	object.get(object.get(writer.attributes, "codepolicy", {}), "refund_operation", "") == "true"
	check_methods := object.get(object.get(writer.attributes, "codepolicy", {}), "refund_approval_methods", "")
	check_methods != ""
	not approval_call_exists(writer.id, check_methods)
	field := input.nodes[edge.to]
	finding := {"message": "refund state is changed without calling a designated approval check", "subject": field.id, "related": [writer.id], "evidence": array.concat(object.get(edge, "evidence_ids", []), object.get(field, "evidence_ids", []))}
]

unguarded_approval_check := [finding |
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "field.store"
	value := input.nodes[edge.from]
	function_id := object.get(object.get(value.attributes, "go", {}), "function_id", "")
	writer := writer_for(function_id)
	object.get(object.get(writer.attributes, "codepolicy", {}), "refund_operation", "") == "true"
	check_methods := object.get(object.get(writer.attributes, "codepolicy", {}), "refund_approval_methods", "")
	check_methods != ""
	store_operation := object.get(object.get(edge.attributes, "go", {}), "ssa_operation_id", "")
	store_operation != ""
	approval_call_exists(writer.id, check_methods)
	approval_guard_exists(writer.id, check_methods)
	not successful_approval_check_dominates(writer.id, check_methods, store_operation)
	field := input.nodes[edge.to]
	finding := {"message": "refund operation is reachable without a successful approval check", "subject": field.id, "related": [writer.id], "evidence": array.concat(object.get(edge, "evidence_ids", []), object.get(field, "evidence_ids", []))}
]

unknowns := array.concat(missing_approval_check_configuration, array.concat(unrecognized_approval_guard, array.concat(missing_store_operation, unobserved_refund_effects)))

missing_approval_check_configuration := [finding |
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "field.store"
	value := input.nodes[edge.from]
	function_id := object.get(object.get(value.attributes, "go", {}), "function_id", "")
	writer := writer_for(function_id)
	object.get(object.get(writer.attributes, "codepolicy", {}), "refund_operation", "") == "true"
	object.get(object.get(writer.attributes, "codepolicy", {}), "refund_approval_methods", "") == ""
	field := input.nodes[edge.to]
	finding := {"message": "refund operation approval check methods are not configured", "subject": field.id, "related": [writer.id], "reason": "declare refund_approval_methods on the classified refund operation method", "evidence": array.concat(object.get(edge, "evidence_ids", []), object.get(field, "evidence_ids", []))}
]

unrecognized_approval_guard := [finding |
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "field.store"
	value := input.nodes[edge.from]
	function_id := object.get(object.get(value.attributes, "go", {}), "function_id", "")
	writer := writer_for(function_id)
	object.get(object.get(writer.attributes, "codepolicy", {}), "refund_operation", "") == "true"
	check_methods := object.get(object.get(writer.attributes, "codepolicy", {}), "refund_approval_methods", "")
	check_methods != ""
	approval_call_exists(writer.id, check_methods)
	not approval_guard_exists(writer.id, check_methods)
	field := input.nodes[edge.to]
	finding := {"message": "approval check has no recognized successful error guard", "subject": field.id, "related": [writer.id], "reason": "the Go slice recognizes error-returning checks guarded by error-nil control flow", "evidence": array.concat(object.get(edge, "evidence_ids", []), object.get(field, "evidence_ids", []))}
]

missing_store_operation := [finding |
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "field.store"
	value := input.nodes[edge.from]
	function_id := object.get(object.get(value.attributes, "go", {}), "function_id", "")
	writer := writer_for(function_id)
	object.get(object.get(writer.attributes, "codepolicy", {}), "refund_operation", "") == "true"
	object.get(object.get(edge.attributes, "go", {}), "ssa_operation_id", "") == ""
	field := input.nodes[edge.to]
	finding := {"message": "refund state write operation identity is unavailable", "subject": field.id, "related": [writer.id], "reason": "the exact SSA store operation is required to compare it with the approval success branch", "evidence": array.concat(object.get(edge, "evidence_ids", []), object.get(field, "evidence_ids", []))}
]

unobserved_refund_effects := [finding |
	some writer_id
	writer := input.nodes[writer_id]
	writer.kind == "method"
	object.get(object.get(writer.attributes, "codepolicy", {}), "refund_operation", "") == "true"
	function_id := object.get(object.get(writer.attributes, "go", {}), "declaration_id", "")
	not has_refund_state_write(function_id)
	finding := {"message": "refund operation method has no directly analyzable refund state write to protect", "subject": writer.id, "related": [], "reason": "this Go slice proves the check guards direct field writes; indirect effects require additional data-flow support"}
]

has_refund_state_write(function_id) if {
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "field.store"
	value := input.nodes[edge.from]
	object.get(object.get(value.attributes, "go", {}), "function_id", "") == function_id
}

writer_for(function_id) := writer if {
	some writer_id
	writer := input.nodes[writer_id]
	writer.kind == "method"
	object.get(object.get(writer.attributes, "go", {}), "declaration_id", "") == function_id
}

approval_call_exists(writer_id, methods) if {
	some call in input.edges
	call.kind == "calls"
	call.from == writer_id
	object.get(object.get(call.attributes, "go", {}), "resolution", "") == "exact"
	target := input.nodes[call.to]
	target.kind == "method"
	approved_method(methods, target.name)
}

approval_guard_exists(writer_id, methods) if {
	some call in input.edges
	call.kind == "calls"
	call.from == writer_id
	object.get(object.get(call.attributes, "go", {}), "resolution", "") == "exact"
	target := input.nodes[call.to]
	target.kind == "method"
	approved_method(methods, target.name)
	call_operation := object.get(object.get(call.attributes, "go", {}), "ssa_operation_id", "")
	some definition in input.edges
	definition.kind == "flows_to"
	definition_node := input.nodes[definition.from]
	definition_node.name == call_operation
	object.get(object.get(definition.attributes, "go", {}), "data_flow_kind", "") == "value.definition"
	some transform in input.edges
	transform.kind == "flows_to"
	transform.from == definition.to
	object.get(object.get(transform.attributes, "go", {}), "data_flow_kind", "") == "value.transform"
	some use in input.edges
	use.kind == "flows_to"
	use.from == transform.to
	if_block := input.nodes[use.to]
	object.get(object.get(use.attributes, "go", {}), "data_flow_kind", "") == "value.use"
	object.get(object.get(if_block.attributes, "go", {}), "kind", "") == "ssa.If"
	some branch in input.edges
	branch.kind == "flows_to"
	branch.from == if_block.id
	condition := object.get(object.get(branch.attributes, "go", {}), "control_flow_condition", "")
	condition == "error_nil" or condition == "error_non_nil"
}

successful_approval_check_dominates(writer_id, methods, store_operation) if {
	some call in input.edges
	call.kind == "calls"
	call.from == writer_id
	object.get(object.get(call.attributes, "go", {}), "resolution", "") == "exact"
	target := input.nodes[call.to]
	target.kind == "method"
	approved_method(methods, target.name)
	call_operation := object.get(object.get(call.attributes, "go", {}), "ssa_operation_id", "")
	some definition in input.edges
	definition.kind == "flows_to"
	definition_node := input.nodes[definition.from]
	definition_node.name == call_operation
	object.get(object.get(definition.attributes, "go", {}), "data_flow_kind", "") == "value.definition"
	some transform in input.edges
	transform.kind == "flows_to"
	transform.from == definition.to
	object.get(object.get(transform.attributes, "go", {}), "data_flow_kind", "") == "value.transform"
	some use in input.edges
	use.kind == "flows_to"
	use.from == transform.to
	if_block := input.nodes[use.to]
	object.get(object.get(use.attributes, "go", {}), "data_flow_kind", "") == "value.use"
	object.get(object.get(if_block.attributes, "go", {}), "kind", "") == "ssa.If"
	some branch in input.edges
	branch.kind == "flows_to"
	branch.from == if_block.id
	condition := object.get(object.get(branch.attributes, "go", {}), "control_flow_condition", "")
	branch_kind := object.get(object.get(branch.attributes, "go", {}), "control_flow_kind", "")
	some pair in successful_branch_pairs
	pair[0] == condition
	pair[1] == branch_kind
	some dominates in input.edges
	dominates.kind == "control_flow_dominates"
	dominates.from == branch.to
	dominates_to := input.nodes[dominates.to]
	dominates_to.name == store_operation
}

writer_exists(function_id) if {
	some writer_id
	writer := input.nodes[writer_id]
	writer.kind == "method"
	object.get(object.get(writer.attributes, "go", {}), "declaration_id", "") == function_id
}

approved_method(methods, name) if {
	names := split(methods, ",")
	names[_] == name
}

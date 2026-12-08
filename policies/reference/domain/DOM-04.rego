package codepolicy.domain.dom04

import rego.v1
import future.keywords.or

result := {"violations": violations, "unknowns": unknowns}

successful_branch_pairs := {["error_nil", "branch.true"], ["error_non_nil", "branch.false"]}

violations := array.concat(missing_check, unguarded_check)

missing_check := [finding |
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "field.store"
	value := input.nodes[edge.from]
	function_id := object.get(object.get(value.attributes, "go", {}), "function_id", "")
	writer := writer_for(function_id)
	object.get(object.get(writer.attributes, "codepolicy", {}), "payment_operation", "") == "true"
	check_methods := object.get(object.get(writer.attributes, "codepolicy", {}), "idempotency_check_methods", "")
	check_methods != ""
	not idempotency_call_exists(writer.id, check_methods)
	field := input.nodes[edge.to]
	finding := {"message": "payment state is changed without calling a designated idempotency check", "subject": field.id, "related": [writer.id], "evidence": array.concat(object.get(edge, "evidence_ids", []), object.get(field, "evidence_ids", []))}
]

unguarded_check := [finding |
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "field.store"
	value := input.nodes[edge.from]
	function_id := object.get(object.get(value.attributes, "go", {}), "function_id", "")
	writer := writer_for(function_id)
	object.get(object.get(writer.attributes, "codepolicy", {}), "payment_operation", "") == "true"
	check_methods := object.get(object.get(writer.attributes, "codepolicy", {}), "idempotency_check_methods", "")
	check_methods != ""
	store_operation := object.get(object.get(edge.attributes, "go", {}), "ssa_operation_id", "")
	store_operation != ""
	idempotency_call_exists(writer.id, check_methods)
	idempotency_guard_exists(writer.id, check_methods)
	not successful_idempotency_dominates(writer.id, check_methods, store_operation)
	field := input.nodes[edge.to]
	finding := {"message": "payment state update is reachable without a successful idempotency check", "subject": field.id, "related": [writer.id], "evidence": array.concat(object.get(edge, "evidence_ids", []), object.get(field, "evidence_ids", []))}
]

unknowns := array.concat(missing_check_configuration, array.concat(unrecognized_check_guard, array.concat(missing_store_operation, unobserved_payment_effects)))

missing_check_configuration := [finding |
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "field.store"
	value := input.nodes[edge.from]
	function_id := object.get(object.get(value.attributes, "go", {}), "function_id", "")
	writer := writer_for(function_id)
	object.get(object.get(writer.attributes, "codepolicy", {}), "payment_operation", "") == "true"
	object.get(object.get(writer.attributes, "codepolicy", {}), "idempotency_check_methods", "") == ""
	field := input.nodes[edge.to]
	finding := {"message": "payment idempotency check methods are not configured", "subject": field.id, "related": [writer.id], "reason": "declare idempotency_check_methods on the classified payment method", "evidence": array.concat(object.get(edge, "evidence_ids", []), object.get(field, "evidence_ids", []))}
]

unrecognized_check_guard := [finding |
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "field.store"
	value := input.nodes[edge.from]
	function_id := object.get(object.get(value.attributes, "go", {}), "function_id", "")
	writer := writer_for(function_id)
	object.get(object.get(writer.attributes, "codepolicy", {}), "payment_operation", "") == "true"
	check_methods := object.get(object.get(writer.attributes, "codepolicy", {}), "idempotency_check_methods", "")
	check_methods != ""
	idempotency_call_exists(writer.id, check_methods)
	not idempotency_guard_exists(writer.id, check_methods)
	field := input.nodes[edge.to]
	finding := {"message": "idempotency check has no recognized successful error guard", "subject": field.id, "related": [writer.id], "reason": "the Go slice recognizes error-returning checks guarded by error-nil control flow", "evidence": array.concat(object.get(edge, "evidence_ids", []), object.get(field, "evidence_ids", []))}
]

missing_store_operation := [finding |
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "field.store"
	value := input.nodes[edge.from]
	function_id := object.get(object.get(value.attributes, "go", {}), "function_id", "")
	writer := writer_for(function_id)
	object.get(object.get(writer.attributes, "codepolicy", {}), "payment_operation", "") == "true"
	object.get(object.get(edge.attributes, "go", {}), "ssa_operation_id", "") == ""
	field := input.nodes[edge.to]
	finding := {"message": "payment state write operation identity is unavailable", "subject": field.id, "related": [writer.id], "reason": "the exact SSA store operation is required to compare it with the idempotency success branch", "evidence": array.concat(object.get(edge, "evidence_ids", []), object.get(field, "evidence_ids", []))}
]

unobserved_payment_effects := [finding |
	some writer_id
	writer := input.nodes[writer_id]
	writer.kind == "method"
	object.get(object.get(writer.attributes, "codepolicy", {}), "payment_operation", "") == "true"
	function_id := object.get(object.get(writer.attributes, "go", {}), "declaration_id", "")
	not has_state_write(function_id)
	finding := {"message": "payment method has no directly analyzable state write to protect", "subject": writer.id, "related": [], "reason": "this Go slice proves the check guards direct field writes; indirect effects require additional data-flow support"}
]

has_state_write(function_id) if {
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

idempotency_call_exists(writer_id, methods) if {
	some call in input.edges
	call.kind == "calls"
	call.from == writer_id
	object.get(object.get(call.attributes, "go", {}), "resolution", "") == "exact"
	target := input.nodes[call.to]
	target.kind == "method"
	approved_method(methods, target.name)
}

idempotency_guard_exists(writer_id, methods) if {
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

successful_idempotency_dominates(writer_id, methods, store_operation) if {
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

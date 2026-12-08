package codepolicy.domain.dom03

import rego.v1
import future.keywords.or

result := {"violations": violations, "unknowns": unknowns}

successful_branch_pairs := {["error_nil", "branch.true"], ["error_non_nil", "branch.false"]}

violations := array.concat(array.concat(missing_validation, unguarded_validation), typescript_validation_violations)

typescript_validation_violations := array.concat(typescript_missing_validation, typescript_success_not_dominating)

typescript_missing_validation := [finding |
	some operation_id
	operation := input.nodes[operation_id]
	operation.kind == "operation"
	attributes := object.get(operation.attributes, "codepolicy", {})
	object.get(attributes, "operation", "") == "domain.state_write"
	owner_type := object.get(attributes, "owner_type", "")
	owner_type != ""
	some state_id
	state := input.nodes[state_id]
	state.kind == "type"
	state.name == owner_type
	object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_type", "") == "true"
	validation_methods := object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_validation_methods", "")
	validation_methods != ""
	allowed_methods := object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_change_methods", "")
	allowed_methods != ""
	writer_name := object.get(attributes, "writer", "")
	approved_method(allowed_methods, writer_name)
	writer := typescript_writer_for(operation)
	not typescript_validation_call_exists(writer.id, validation_methods)
	finding := {"message": "domain state is changed without calling a designated validation method", "subject": operation.id, "related": [state.id, writer.id], "evidence": operation.evidence_ids}
]

typescript_success_not_dominating := [finding |
	some operation_id
	operation := input.nodes[operation_id]
	operation.kind == "operation"
	attributes := object.get(operation.attributes, "codepolicy", {})
	object.get(attributes, "operation", "") == "domain.state_write"
	owner_type := object.get(attributes, "owner_type", "")
	owner_type != ""
	some state_id
	state := input.nodes[state_id]
	state.kind == "type"
	state.name == owner_type
	object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_type", "") == "true"
	validation_methods := object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_validation_methods", "")
	allowed_methods := object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_change_methods", "")
	validation_methods != ""
	approved_method(allowed_methods, object.get(attributes, "writer", ""))
	writer := typescript_writer_for(operation)
	typescript_validation_guard_exists(writer.id, validation_methods)
	not typescript_successful_validation_dominates(writer.id, validation_methods, operation)
	finding := {"message": "state update is reachable without a successful validation guard", "subject": operation.id, "related": [state.id, writer.id], "evidence": operation.evidence_ids}
]

typescript_validation_unknowns := [finding |
	some operation_id
	operation := input.nodes[operation_id]
	operation.kind == "operation"
	attributes := object.get(operation.attributes, "codepolicy", {})
	object.get(attributes, "operation", "") == "domain.state_write"
	some state_id
	state := input.nodes[state_id]
	state.kind == "type"
	object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_type", "") == "true"
	owner_type := object.get(attributes, "owner_type", "")
	(owner_type == "" or state.name == owner_type)
	allowed_methods := object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_change_methods", "")
	validation_methods := object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_validation_methods", "")
	writer_name := object.get(attributes, "writer", "")
	allowed_methods == "" or validation_methods == "" or object.get(attributes, "owner_type_resolution", "") != "exact" or object.get(attributes, "field", "") == "" or writer_name == ""
	finding := {"message": "domain state validation cannot be established for this TypeScript write", "subject": operation.id, "related": [state.id], "reason": "owner type, field, writer, or validation configuration is unresolved", "evidence": operation.evidence_ids}
]

typescript_guard_unknowns := [finding |
	some operation_id
	operation := input.nodes[operation_id]
	operation.kind == "operation"
	attributes := object.get(operation.attributes, "codepolicy", {})
	object.get(attributes, "operation", "") == "domain.state_write"
	owner_type := object.get(attributes, "owner_type", "")
	some state_id
	state := input.nodes[state_id]
	state.kind == "type"
	state.name == owner_type
	object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_type", "") == "true"
	validation_methods := object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_validation_methods", "")
	validation_methods != ""
	writer := typescript_writer_for(operation)
	typescript_validation_call_exists(writer.id, validation_methods)
	not typescript_validation_guard_exists(writer.id, validation_methods)
	finding := {"message": "validation call has no recognized successful boolean guard", "subject": operation.id, "related": [state.id, writer.id], "reason": "the TypeScript slice recognizes a direct boolean validator in an if condition", "evidence": operation.evidence_ids}
]

typescript_writer_for(operation) := writer if {
	some edge in input.edges
	edge.kind == "contains"
	edge.to == operation.id
	writer := input.nodes[edge.from]
	writer.kind == "method"
	object.get(object.get(operation.attributes, "typescript", {}), "caller", "") == object.get(object.get(writer.attributes, "typescript", {}), "declaration_id", "")
}

typescript_validation_call_exists(writer_id, methods) if {
	some call in input.edges
	call.kind == "calls"
	call.from == writer_id
	object.get(object.get(call.attributes, "typescript", {}), "resolution", "") == "exact"
	target := input.nodes[call.to]
	target.kind == "method"
	approved_method(methods, target.name)
}

typescript_validation_guard_exists(writer_id, methods) if {
	some call in input.edges
	call.kind == "calls"
	call.from == writer_id
	object.get(object.get(call.attributes, "typescript", {}), "resolution", "") == "exact"
	target := input.nodes[call.to]
	target.kind == "method"
	approved_method(methods, target.name)
	object.get(object.get(call.attributes, "typescript", {}), "guard_resolution", "") == "exact"
	object.get(object.get(call.attributes, "typescript", {}), "guard_success_branch", "") != ""
	object.get(object.get(call.attributes, "typescript", {}), "control_flow_block", "") != ""
}

typescript_successful_validation_dominates(writer_id, methods, operation) if {
	some call in input.edges
	call.kind == "calls"
	call.from == writer_id
	object.get(object.get(call.attributes, "typescript", {}), "resolution", "") == "exact"
	target := input.nodes[call.to]
	target.kind == "method"
	approved_method(methods, target.name)
	object.get(object.get(call.attributes, "typescript", {}), "guard_resolution", "") == "exact"
	call_block_id := object.get(object.get(call.attributes, "typescript", {}), "control_flow_block", "")
	success_branch := object.get(object.get(call.attributes, "typescript", {}), "guard_success_branch", "")
	some branch_id
	branch := input.nodes[branch_id]
	object.get(object.get(branch.attributes, "typescript", {}), "block_id", "") == call_block_id
	object.get(object.get(branch.attributes, "typescript", {}), "control_flow_kind", "") == "branch"
	some success_edge in input.edges
	success_edge.kind == "flows_to"
	success_edge.from == branch.id
	object.get(object.get(success_edge.attributes, "typescript", {}), "control_flow_condition", "") == success_branch
	write_block_id := object.get(object.get(operation.attributes, "codepolicy", {}), "control_flow_block", "")
	write_block_id != ""
	some write_block_id_node
	write_block := input.nodes[write_block_id_node]
	object.get(object.get(write_block.attributes, "typescript", {}), "block_id", "") == write_block_id
	typescript_block_dominates(success_edge.to, write_block.id)
}

typescript_block_dominates(block_id, block_id)

typescript_block_dominates(from, to) if {
	some dominance in input.edges
	dominance.kind == "control_flow_dominates"
	dominance.from == from
	dominance.to == to
}

missing_validation := [finding |
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "field.store"
	field := input.nodes[edge.to]
	owner_package := object.get(object.get(field.attributes, "go", {}), "field_owner_package", "")
	owner_type := object.get(object.get(field.attributes, "go", {}), "field_owner_type", "")
	owner_package != ""
	owner_type != ""
	some state_id
	state := input.nodes[state_id]
	state.kind == "type"
	state.name == owner_type
	object.get(object.get(state.attributes, "go", {}), "package_import_path", "") == owner_package
	object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_type", "") == "true"
	validation_methods := object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_validation_methods", "")
	validation_methods != ""
	value := input.nodes[edge.from]
	function_id := object.get(object.get(value.attributes, "go", {}), "function_id", "")
	writer := writer_for(function_id)
	object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_change_methods", "") != ""
	approved_method(object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_change_methods", ""), writer.name)
	not validation_call_exists(writer.id, validation_methods)
	finding := {"message": "domain state is changed without calling a designated validation method", "subject": field.id, "related": [state.id, writer.id], "evidence": array.concat(object.get(edge, "evidence_ids", []), object.get(field, "evidence_ids", []))}
]

unguarded_validation := [finding |
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "field.store"
	field := input.nodes[edge.to]
	owner_package := object.get(object.get(field.attributes, "go", {}), "field_owner_package", "")
	owner_type := object.get(object.get(field.attributes, "go", {}), "field_owner_type", "")
	owner_package != ""
	owner_type != ""
	some state_id
	state := input.nodes[state_id]
	state.kind == "type"
	state.name == owner_type
	object.get(object.get(state.attributes, "go", {}), "package_import_path", "") == owner_package
	object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_type", "") == "true"
	validation_methods := object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_validation_methods", "")
	validation_methods != ""
	value := input.nodes[edge.from]
	function_id := object.get(object.get(value.attributes, "go", {}), "function_id", "")
	writer := writer_for(function_id)
	approved_method(object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_change_methods", ""), writer.name)
	store_operation := object.get(object.get(edge.attributes, "go", {}), "ssa_operation_id", "")
	store_operation != ""
	validation_guard_exists(writer.id, validation_methods)
	not successful_validation_dominates(writer.id, validation_methods, store_operation)
	finding := {"message": "state update is reachable without a successful validation guard", "subject": field.id, "related": [state.id, writer.id], "evidence": array.concat(object.get(edge, "evidence_ids", []), object.get(field, "evidence_ids", []))}
]

unknowns := array.concat(array.concat(array.concat(missing_validation_configuration, array.concat(unrecognized_validation_guard, array.concat(missing_store_operation, unresolved_writers))), typescript_validation_unknowns), typescript_guard_unknowns)

missing_validation_configuration := [finding |
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "field.store"
	field := input.nodes[edge.to]
	owner_package := object.get(object.get(field.attributes, "go", {}), "field_owner_package", "")
	owner_type := object.get(object.get(field.attributes, "go", {}), "field_owner_type", "")
	owner_package != ""
	owner_type != ""
	some state_id
	state := input.nodes[state_id]
	state.kind == "type"
	state.name == owner_type
	object.get(object.get(state.attributes, "go", {}), "package_import_path", "") == owner_package
	object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_type", "") == "true"
	object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_validation_methods", "") == ""
	finding := {"message": "domain state validation methods are not configured", "subject": field.id, "related": [state.id], "reason": "declare domain_state_validation_methods on the type", "evidence": array.concat(object.get(edge, "evidence_ids", []), object.get(field, "evidence_ids", []))}
]

unrecognized_validation_guard := [finding |
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "field.store"
	field := input.nodes[edge.to]
	owner_package := object.get(object.get(field.attributes, "go", {}), "field_owner_package", "")
	owner_type := object.get(object.get(field.attributes, "go", {}), "field_owner_type", "")
	owner_package != ""
	owner_type != ""
	some state_id
	state := input.nodes[state_id]
	state.kind == "type"
	state.name == owner_type
	object.get(object.get(state.attributes, "go", {}), "package_import_path", "") == owner_package
	object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_type", "") == "true"
	validation_methods := object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_validation_methods", "")
	validation_methods != ""
	value := input.nodes[edge.from]
	function_id := object.get(object.get(value.attributes, "go", {}), "function_id", "")
	writer := writer_for(function_id)
	approved_method(object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_change_methods", ""), writer.name)
	validation_call_exists(writer.id, validation_methods)
	not validation_guard_exists(writer.id, validation_methods)
	finding := {"message": "validation call has no recognized successful error guard", "subject": field.id, "related": [state.id, writer.id], "reason": "the Go slice recognizes error-returning validators with error-nil control-flow guards", "evidence": array.concat(object.get(edge, "evidence_ids", []), object.get(field, "evidence_ids", []))}
]

missing_store_operation := [finding |
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "field.store"
	field := input.nodes[edge.to]
	owner_package := object.get(object.get(field.attributes, "go", {}), "field_owner_package", "")
	owner_type := object.get(object.get(field.attributes, "go", {}), "field_owner_type", "")
	owner_package != ""
	owner_type != ""
	some state_id
	state := input.nodes[state_id]
	state.kind == "type"
	state.name == owner_type
	object.get(object.get(state.attributes, "go", {}), "package_import_path", "") == owner_package
	object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_type", "") == "true"
	value := input.nodes[edge.from]
	function_id := object.get(object.get(value.attributes, "go", {}), "function_id", "")
	writer := writer_for(function_id)
	approved_method(object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_change_methods", ""), writer.name)
	object.get(object.get(edge.attributes, "go", {}), "ssa_operation_id", "") == ""
	finding := {"message": "state write operation identity is unavailable", "subject": field.id, "related": [state.id, writer.id], "reason": "the exact SSA store operation is required to compare it with the validation success branch", "evidence": array.concat(object.get(edge, "evidence_ids", []), object.get(field, "evidence_ids", []))}
]

unresolved_writers := [finding |
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "field.store"
	field := input.nodes[edge.to]
	owner_package := object.get(object.get(field.attributes, "go", {}), "field_owner_package", "")
	owner_type := object.get(object.get(field.attributes, "go", {}), "field_owner_type", "")
	owner_package != ""
	owner_type != ""
	some state_id
	state := input.nodes[state_id]
	state.kind == "type"
	state.name == owner_type
	object.get(object.get(state.attributes, "go", {}), "package_import_path", "") == owner_package
	object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_type", "") == "true"
	value := input.nodes[edge.from]
	function_id := object.get(object.get(value.attributes, "go", {}), "function_id", "")
	not writer_exists(function_id)
	finding := {"message": "state write could not be linked to a method declaration", "subject": field.id, "related": [state.id], "reason": "method identity is unavailable in the shared model", "evidence": array.concat(object.get(edge, "evidence_ids", []), object.get(field, "evidence_ids", []))}
]

writer_for(function_id) := writer if {
	some writer_id
	writer := input.nodes[writer_id]
	writer.kind == "method"
	object.get(object.get(writer.attributes, "go", {}), "declaration_id", "") == function_id
}

approved_method(methods, name) if {
	names := split(methods, ",")
	names[_] == name
}

validation_call_exists(writer_id, methods) if {
	some call in input.edges
	call.kind == "calls"
	call.from == writer_id
	object.get(object.get(call.attributes, "go", {}), "resolution", "") == "exact"
	target := input.nodes[call.to]
	target.kind == "method"
	approved_method(methods, target.name)
}

validation_guard_exists(writer_id, methods) if {
	some call in input.edges
	call.kind == "calls"
	call.from == writer_id
	object.get(object.get(call.attributes, "go", {}), "resolution", "") == "exact"
	target := input.nodes[call.to]
	target.kind == "method"
	approved_method(methods, target.name)
	call_operation := object.get(object.get(call.attributes, "go", {}), "ssa_operation_id", "")
	call_operation != ""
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

successful_validation_dominates(writer_id, methods, store_operation) if {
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

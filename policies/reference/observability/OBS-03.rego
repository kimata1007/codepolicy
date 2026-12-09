package codepolicy.observability.obs03

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := array.concat(go_missing_error_log, ts_missing_error_log)
unknowns := array.concat(go_unresolved_error_path, ts_unresolved_error_path)

go_functions := [fn |
	some id
	fn := input.nodes[id]
	fn.kind == "method"
	object.get(object.get(fn.attributes, "codepolicy", {}), "error_logging_required", "") == "true"
	fn.language == "go"
]

go_handled_errors := [call |
	some call in input.edges
	call.kind == "calls"
	some fn in go_functions
	call.from == fn.id
	object.get(object.get(call.attributes, "go", {}), "error_handling_resolution", "") == "handled"
]

go_unresolved_error_path := array.concat(go_unresolved_error_without_call, go_unresolved_error_dynamic)

go_unresolved_error_without_call := [finding |
	some fn in go_functions
	go_error_branch_exists(fn)
	not go_has_handled_error(fn.id)
	finding := {"message": "the classified method has an error branch without a resolved error-producing call", "subject": fn.id, "related": [], "reason": "the Go call graph must resolve the error result before its failure path can be checked", "evidence": fn.evidence_ids}
]

go_unresolved_error_dynamic := [finding |
	some call in go_handled_errors
	object.get(object.get(call.attributes, "go", {}), "resolution", "") != "exact"
	fn := input.nodes[call.from]
	finding := {"message": "the error-producing call target is unresolved", "subject": call.to, "related": [fn.id], "reason": "interface and dynamic error-producing calls are outside this Go slice", "evidence": call.evidence_ids}
]

go_has_handled_error(function_id) if {
	some call in go_handled_errors
	call.from == function_id
}

go_error_branch_exists(fn) if {
	some edge in error_failure_edges(fn)
}

go_missing_error_log := [finding |
	some fn in go_functions
	some call in go_handled_errors
	call.from == fn.id
	object.get(object.get(call.attributes, "go", {}), "resolution", "") == "exact"
	some branch_edge in error_failure_edges(fn)
	not go_log_in_failure_path(fn, branch_edge.to)
	branch := input.nodes[branch_edge.from]
	finding := {"message": "an error failure path has no recognized log operation", "subject": branch.id, "related": [fn.id, call.to], "evidence": array.concat(branch.evidence_ids, call.evidence_ids)}
]

error_failure_edges(fn) := [edge |
	some edge in input.edges
	edge.kind == "flows_to"
	branch := input.nodes[edge.from]
	branch.kind == "language_specific.go_basic_block"
	branch_function_id := object.get(object.get(branch.attributes, "go", {}), "function_id", "")
	branch_function_id == object.get(object.get(fn.attributes, "go", {}), "declaration_id", "")
	object.get(object.get(branch.attributes, "go", {}), "kind", "") == "ssa.If"
	condition := object.get(object.get(edge.attributes, "go", {}), "control_flow_condition", "")
	branch_kind := object.get(object.get(edge.attributes, "go", {}), "control_flow_kind", "")
	[condition, branch_kind] in {["error_non_nil", "branch.true"], ["error_nil", "branch.false"]}
]

go_log_in_failure_path(fn, failure_block_id) if {
	some op_id
	op := input.nodes[op_id]
	op.kind == "operation"
	op.language == "go"
	object.get(object.get(op.attributes, "codepolicy", {}), "operation", "") == "log.write"
	object.get(object.get(op.attributes, "codepolicy", {}), "caller_function", "") == fn.id
	log_block_id := object.get(object.get(op.attributes, "codepolicy", {}), "control_flow_block_id", "")
	go_block_reaches_log(failure_block_id, log_block_id)
}

go_block_reaches_log(failure_block_id, log_block_id) if {
	failure_block := input.nodes[failure_block_id]
	failure_block.name == log_block_id
}

go_block_reaches_log(failure_block_id, log_block_id) if {
	some dominance in input.edges
	dominance.kind == "control_flow_dominates"
	dominance.from == failure_block_id
	log_block := input.nodes[dominance.to]
	log_block.name == log_block_id
}

ts_functions := [fn |
	some id
	fn := input.nodes[id]
	fn.kind == "method"
	fn.language == "typescript"
	object.get(object.get(fn.attributes, "codepolicy", {}), "error_logging_required", "") == "true"
]

ts_handled_errors := [call |
	some call in input.edges
	call.kind == "calls"
	some fn in ts_functions
	call.from == fn.id
	object.get(object.get(call.attributes, "typescript", {}), "error_handling_resolution", "") == "handled"
]

ts_unresolved_error_path := array.concat(ts_unresolved_error_without_handled_call, ts_unresolved_error_handler)

ts_unresolved_error_without_handled_call := [finding |
	some fn in ts_functions
	not ts_has_handled_error(fn.id)
	finding := {"message": "no supported handled error path was identified", "subject": fn.id, "related": [], "reason": "this TypeScript slice recognizes promise catch callbacks; unhandled, try/catch, and unsupported async paths remain UNKNOWN", "evidence": fn.evidence_ids}
]

ts_unresolved_error_handler := [finding |
	some call in ts_handled_errors
	object.get(object.get(call.attributes, "typescript", {}), "error_handler_function", "") == ""
	fn := input.nodes[call.from]
	finding := {"message": "the promise error handler function could not be resolved", "subject": call.to, "related": [fn.id], "reason": "the catch callback must be a directly visible function or arrow function", "evidence": call.evidence_ids}
]

ts_missing_error_log := [finding |
	some call in ts_handled_errors
	fn := input.nodes[call.from]
	handler_id := object.get(object.get(call.attributes, "typescript", {}), "error_handler_function", "")
	handler_id != ""
	object.get(object.get(call.attributes, "typescript", {}), "resolution", "") in {"exact", "external"}
	not ts_handler_logs(handler_id)
	finding := {"message": "the handled promise error path has no recognized log operation", "subject": call.to, "related": [fn.id, handler_id], "evidence": call.evidence_ids}
]

ts_has_handled_error(function_id) if {
	some call in ts_handled_errors
	call.from == function_id
}

ts_handler_logs(handler_id) if {
	some op_id
	op := input.nodes[op_id]
	op.kind == "operation"
	op.language == "typescript"
	object.get(object.get(op.attributes, "codepolicy", {}), "operation", "") == "log.write"
	object.get(object.get(op.attributes, "codepolicy", {}), "caller_function", "") == handler_id
}

package codepolicy.security.sec05

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some handler in input.nodes
	object.get(object.get(handler.attributes, "codepolicy", {}), "external_input_required", "") == "true"
	some write in input.facts
	write.kind == "database.write"
	owner := containing_function(write.subject)
	owner.id == handler.id
	some source in input.nodes
	is_handler_parameter(handler, source)
	data_flow_reaches(source.id, write.subject)
	not has_validating_call(handler, source, write.subject)
	not has_uncertain_validation_candidate(handler, source, write.subject)
	not call_graph_incomplete_for(handler)
	finding := {"message": "external input reaches a database update without a dominating fail-closed validation call", "subject": write.subject, "related": [handler.id, source.id], "evidence": write.evidence_ids}
]

unknowns := array.concat(array.concat(unresolved_input_flows, incomplete_analysis), uncertain_candidates)

unresolved_input_flows := [finding |
	some handler in input.nodes
	object.get(object.get(handler.attributes, "codepolicy", {}), "external_input_required", "") == "true"
	some write in input.facts
	write.kind == "database.write"
	containing_function(write.subject).id == handler.id
	not has_analyzed_parameter_flow(handler, write.subject)
	finding := {"message": "the input-to-update data-flow path could not be established", "reason": "external input parameters or a direct flow to the write are missing from the model", "subject": write.subject, "related": [handler.id], "evidence": write.evidence_ids}
]

incomplete_analysis := [finding |
	some handler in input.nodes
	object.get(object.get(handler.attributes, "codepolicy", {}), "external_input_required", "") == "true"
	some write in input.facts
	write.kind == "database.write"
	containing_function(write.subject).id == handler.id
	call_graph_incomplete_for(handler)
	finding := {"message": "input validation cannot be established with incomplete call or control-flow analysis", "reason": "required call graph or control-flow coverage is incomplete", "subject": write.subject, "related": [handler.id], "evidence": write.evidence_ids}
]

uncertain_candidates := [finding |
	some handler in input.nodes
	object.get(object.get(handler.attributes, "codepolicy", {}), "external_input_required", "") == "true"
	some write in input.facts
	write.kind == "database.write"
	containing_function(write.subject).id == handler.id
	some source in input.nodes
	is_handler_parameter(handler, source)
	data_flow_reaches(source.id, write.subject)
	not has_validating_call(handler, source, write.subject)
	has_uncertain_validation_candidate(handler, source, write.subject)
	not call_graph_incomplete_for(handler)
	finding := {"message": "an earlier call may validate the external input but is not classified as fail-closed validation", "reason": "input_validation_candidate_unproven", "subject": write.subject, "related": [handler.id, source.id], "evidence": write.evidence_ids}
]

has_validating_call(handler, source, write_id) if {
	some call in input.edges
	call.kind == "calls"
	call.from == handler.id
	call.certainty == "exact"
	target := input.nodes[call.to]
	codepolicy := object.get(target.attributes, "codepolicy", {})
	object.get(codepolicy, "security_role", "") == "input_validation"
	object.get(codepolicy, "validation_behavior", "") == "fail_closed"
	validator_accepts_source(target, source)
	call_dominates_write(handler.id, call, write_id)
}

validator_accepts_source(validator, source) if {
	validator_id := function_declaration_id(validator)
	some parameter in input.nodes
	is_function_parameter(parameter, validator_id)
	data_flow_reaches(source.id, parameter.id)
}

has_uncertain_validation_candidate(handler, source, write_id) if {
	some call in input.edges
	call.kind == "calls"
	call.from == handler.id
	call.certainty == "exact"
	call_precedes_write(call, input.nodes[write_id])
	target := input.nodes[call.to]
	codepolicy := object.get(target.attributes, "codepolicy", {})
	object.get(codepolicy, "security_role", "") != "input_validation"
	validator_accepts_source(target, source)
}

has_uncertain_validation_candidate(handler, source, write_id) if {
	some call in input.edges
	call.kind == "calls"
	call.from == handler.id
	call.certainty == "exact"
	call_precedes_write(call, input.nodes[write_id])
	target := input.nodes[call.to]
	codepolicy := object.get(target.attributes, "codepolicy", {})
	object.get(codepolicy, "security_role", "") == "input_validation"
	object.get(codepolicy, "validation_behavior", "") != "fail_closed"
	validator_accepts_source(target, source)
}

call_dominates_write(function_id, call, write_id) if {
	call_block := control_flow_block_for_call(call)
	write_block := control_flow_block_for_operation(input.nodes[write_id])
	some entry in input.edges
	entry.kind == "control_flow_entry"
	entry.from == function_id
	reachable(entry.to, call_block)
	reachable(call_block, write_block)
	not reachable_avoiding(entry.to, write_block, call_block)
}

call_precedes_write(call, write) if {
	some evidence_id in call.evidence_ids
	call_evidence := input.evidence[evidence_id]
	call_evidence.location.path == write.location.path
	call_evidence.location.start_line < write.location.start_line
}

has_analyzed_parameter_flow(handler, write_id) if {
	some source in input.nodes
	is_handler_parameter(handler, source)
	data_flow_reaches(source.id, write_id)
}

is_handler_parameter(handler, value) if {
	handler_id := function_declaration_id(handler)
	is_function_parameter(value, handler_id)
}

is_function_parameter(value, function_id) if {
	function_id != ""
	object.get(object.get(value.attributes, "go", {}), "function_id", "") == function_id
	object.get(object.get(value.attributes, "go", {}), "value_kind", "") == "parameter"
}

is_function_parameter(value, function_id) if {
	function_id != ""
	object.get(object.get(value.attributes, "typescript", {}), "function_id", "") == function_id
	object.get(object.get(value.attributes, "typescript", {}), "value_kind", "") == "parameter"
}

function_declaration_id(function) := declaration_id if {
	declaration_id := object.get(object.get(function.attributes, "go", {}), "declaration_id", "")
	declaration_id != ""
}

function_declaration_id(function) := declaration_id if {
	declaration_id := object.get(object.get(function.attributes, "typescript", {}), "declaration_id", "")
	declaration_id != ""
}

containing_function(node_id) := owner if {
	some edge in input.edges
	edge.kind == "contains"
	edge.to == node_id
	owner := input.nodes[edge.from]
	owner.kind == "function"
}

data_flow_reaches(from, to) if {
	from == to
}

data_flow_reaches(from, to) if {
	some edge in input.edges
	edge.kind == "flows_to"
	edge.from == from
	edge.to == to
	data_flow_edge(edge)
}

data_flow_reaches(from, to) if {
	some edge in input.edges
	edge.kind == "flows_to"
	edge.from == from
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "direct_call_argument"
	some operation in input.nodes
	operation.id == to
	operation.kind == "operation"
	ssa_id := object.get(object.get(operation.attributes, "codepolicy", {}), "ssa_operation_id", "")
	ssa_id != ""
	some block in input.nodes
	block.id == edge.to
	block.name == ssa_id
}

data_flow_reaches(from, to) if {
	data_graph := {source: destinations |
		some edge in input.edges
		edge.kind == "flows_to"
		data_flow_edge(edge)
		source := edge.from
		destinations := {candidate.to |
			some candidate in input.edges
			candidate.kind == "flows_to"
			data_flow_edge(candidate)
			candidate.from == source
		}
	}
	reachable_nodes := graph.reachable(data_graph, {from})
	to in reachable_nodes
}

data_flow_edge(edge) if {
	kind := object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "")
	kind in {"value.transform", "value.merge", "field.store", "field.load", "field.alias", "memory.store", "memory.load", "memory.alias", "argument", "return", "semantic_input", "direct_call_argument"}
}

data_flow_edge(edge) if {
	kind := object.get(object.get(edge.attributes, "typescript", {}), "data_flow_kind", "")
	kind in {"assignment", "call.argument", "call.return", "semantic_input", "direct_call_argument"}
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

control_flow_block_for_operation(operation) := node.id if {
	block_id := object.get(object.get(operation.attributes, "codepolicy", {}), "control_flow_block", "")
	block_id != ""
	node := typescript_control_flow_node(block_id)
}

control_flow_block_for_operation(operation) := node.id if {
	ssa_id := object.get(object.get(operation.attributes, "codepolicy", {}), "ssa_operation_id", "")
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
	nodes := graph.reachable(control_flow_graph, {from})
	to in nodes
}

reachable_avoiding(from, to, excluded) if {
	graph_without_check := {source: destinations |
		some edge in input.edges
		edge.kind == "flows_to"
		control_flow_edge(edge)
		edge.from != excluded
		edge.to != excluded
		source := edge.from
		destinations := {candidate.to |
			some candidate in input.edges
			candidate.kind == "flows_to"
			control_flow_edge(candidate)
			candidate.from == source
			candidate.from != excluded
			candidate.to != excluded
		}
	}
	nodes := graph.reachable(graph_without_check, {from})
	to in nodes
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

call_graph_incomplete_for(handler) if {
	some fact in input.facts
	fact.kind == "call.unresolved"
	fact.subject == handler.id
}

call_graph_incomplete_for(handler) if {
	some coverage in input.coverage
	coverage.feature == "control_flow"
	coverage.scope == "repository"
	coverage.status != "complete"
}

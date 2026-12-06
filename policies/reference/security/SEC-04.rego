package codepolicy.security.sec04

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some operation in input.nodes
	object.get(object.get(operation.attributes, "codepolicy", {}), "admin_operation", "") == "true"
	required_permission := object.get(object.get(operation.attributes, "codepolicy", {}), "required_permission", "")
	required_permission != ""
	some write in input.facts
	write.kind == "database.write"
	write_owner := containing_function(write.subject)
	write_owner.id == operation.id
	admin_operation_path(operation.id, operation.id)
	not matching_admin_check_dominates(operation.id, required_permission, write.subject)
	not uncertain_candidate(operation.id, required_permission, write.subject)
	not analysis_incomplete
	finding := {"message": "administrator operation reaches a data update without the required permission check", "subject": write.subject, "related": [operation.id], "evidence": write.evidence_ids}
]

unknowns := array.concat(array.concat(incomplete_findings, candidate_findings), missing_permission_metadata)

incomplete_findings := [finding |
	some operation in input.nodes
	object.get(object.get(operation.attributes, "codepolicy", {}), "admin_operation", "") == "true"
	required_permission := object.get(object.get(operation.attributes, "codepolicy", {}), "required_permission", "")
	required_permission != ""
	some write in input.facts
	write.kind == "database.write"
	containing_function(write.subject).id == operation.id
	admin_operation_path(operation.id, operation.id)
	analysis_incomplete
	finding := {"message": "administrator permission enforcement cannot be established with incomplete analysis", "reason": "required call graph, semantic operation, or control-flow coverage is incomplete", "subject": write.subject, "related": [operation.id], "evidence": write.evidence_ids}
]

candidate_findings := [finding |
	some operation in input.nodes
	object.get(object.get(operation.attributes, "codepolicy", {}), "admin_operation", "") == "true"
	required_permission := object.get(object.get(operation.attributes, "codepolicy", {}), "required_permission", "")
	required_permission != ""
	some write in input.facts
	write.kind == "database.write"
	containing_function(write.subject).id == operation.id
	admin_operation_path(operation.id, operation.id)
	not matching_admin_check_dominates(operation.id, required_permission, write.subject)
	uncertain_candidate(operation.id, required_permission, write.subject)
	not analysis_incomplete
	finding := {"message": "an earlier unclassified or mismatched check may enforce the required permission", "reason": "administrator_permission_check_unproven", "subject": write.subject, "related": [operation.id], "evidence": write.evidence_ids}
]

missing_permission_metadata := [finding |
	some operation in input.nodes
	object.get(object.get(operation.attributes, "codepolicy", {}), "admin_operation", "") == "true"
	object.get(object.get(operation.attributes, "codepolicy", {}), "required_permission", "") == ""
	finding := {"message": "administrator operation has no declared required permission", "reason": "required_permission_missing", "subject": operation.id, "evidence": operation.evidence_ids}
]

admin_operation_path(function_id, operation_id) if {
	operation_id == function_id
}

admin_operation_path(function_id, operation_id) if {
	some edge in input.edges
	edge.kind == "contains"
	edge.from == function_id
	edge.to == operation_id
}

matching_admin_check_dominates(function_id, permission, write_id) if {
	some edge in input.edges
	edge.kind == "calls"
	edge.from == function_id
	edge.certainty == "exact"
	target := input.nodes[edge.to]
	attributes := object.get(target.attributes, "codepolicy", {})
	object.get(attributes, "security_role", "") == "administrator_authorization"
	object.get(attributes, "permission", "") == permission
	check_block := control_flow_block_for_call(edge)
	write_block := control_flow_block_for_operation(input.nodes[write_id])
	some entry in input.edges
	entry.kind == "control_flow_entry"
	entry.from == function_id
	reachable(entry.to, check_block)
	reachable(check_block, write_block)
	not reachable_avoiding(entry.to, write_block, check_block)
}

uncertain_candidate(function_id, permission, write_id) if {
	some edge in input.edges
	edge.kind == "calls"
	edge.from == function_id
	edge.certainty == "exact"
	write_operation := input.nodes[write_id]
	some evidence_id in edge.evidence_ids
	call_evidence := input.evidence[evidence_id]
	call_evidence.location.path == write_operation.location.path
	call_evidence.location.start_line < write_operation.location.start_line
	call_block := control_flow_block_for_call(edge)
	write_block := control_flow_block_for_operation(input.nodes[write_id])
	reachable(call_block, write_block)
	target := input.nodes[edge.to]
	attributes := object.get(target.attributes, "codepolicy", {})
	object.get(attributes, "security_role", "") != "administrator_authorization"
}

uncertain_candidate(function_id, permission, write_id) if {
	some edge in input.edges
	edge.kind == "calls"
	edge.from == function_id
	edge.certainty == "exact"
	write_operation := input.nodes[write_id]
	some evidence_id in edge.evidence_ids
	call_evidence := input.evidence[evidence_id]
	call_evidence.location.path == write_operation.location.path
	call_evidence.location.start_line < write_operation.location.start_line
	call_block := control_flow_block_for_call(edge)
	write_block := control_flow_block_for_operation(input.nodes[write_id])
	reachable(call_block, write_block)
	target := input.nodes[edge.to]
	attributes := object.get(target.attributes, "codepolicy", {})
	object.get(attributes, "security_role", "") == "administrator_authorization"
	object.get(attributes, "permission", "") != permission
}

containing_function(node_id) := owner if {
	some edge in input.edges
	edge.kind == "contains"
	edge.to == node_id
	owner := input.nodes[edge.from]
}

control_flow_block_for_call(edge) := node.id if {
	block_id := object.get(object.get(edge.attributes, "typescript", {}), "control_flow_block", "")
	block_id != ""
	node := typescript_control_flow_node(block_id)
	}

typescript_control_flow_node(block_id) := node if {
	some node in input.nodes
	node.kind == "operation"
	object.get(object.get(node.attributes, "typescript", {}), "block_id", "") == block_id
}

control_flow_block_for_call(edge) := node.id if {
	ssa_id := object.get(object.get(edge.attributes, "go", {}), "ssa_operation_id", "")
	ssa_id != ""
	some node in input.nodes
	node.kind == "language_specific.go_basic_block"
	node.name == ssa_id
}

control_flow_block_for_operation(operation) := node.id if {
	block_id := object.get(object.get(operation.attributes, "codepolicy", {}), "control_flow_block", "")
	block_id != ""
	node := typescript_control_flow_node(block_id)
}

control_flow_block_for_operation(operation) := node.id if {
	ssa_id := object.get(object.get(operation.attributes, "codepolicy", {}), "ssa_operation_id", "")
	ssa_id != ""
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

analysis_incomplete if {
	some feature in {"call_graph", "semantic_operations", "control_flow"}
	some coverage in input.coverage
	coverage.feature == feature
	coverage.scope == "repository"
	coverage.status != "complete"
}

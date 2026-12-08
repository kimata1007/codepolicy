package codepolicy.database.db05

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some begin in input.facts
	begin.kind == "transaction.begin"
	some request in external_requests(begin)
	begin_block := control_flow_node_for_operation(begin)
	request_block := control_flow_node_for_operation(request)
	function_id := operation_function_id(begin)
	end_blocks := transaction_end_blocks(begin)
	cfg_map := control_flow_graph(function_id, end_blocks)
	request_block in graph.reachable(cfg_map, {begin_block})
	finding := {"message": "external HTTP request can occur while a database transaction is active", "subject": request.subject, "related": [begin.subject], "evidence": array.concat(request.evidence_ids, begin.evidence_ids)}
]

unknowns := array.concat(missing_begin_block, missing_request_block)

missing_begin_block := [finding |
	some begin in input.facts
	begin.kind == "transaction.begin"
	some request in external_requests(begin)
	not has_control_flow_node(begin)
	finding := {"message": "transaction lifetime at this external HTTP request cannot be established", "reason": "the transaction begin has no resolved control-flow block", "subject": request.subject, "related": [begin.subject], "evidence": array.concat(request.evidence_ids, begin.evidence_ids)}
]

missing_request_block := [finding |
	some begin in input.facts
	begin.kind == "transaction.begin"
	some request in external_requests(begin)
	not has_control_flow_node(request)
	finding := {"message": "transaction lifetime at this external HTTP request cannot be established", "reason": "the external request has no resolved control-flow block", "subject": request.subject, "related": [begin.subject], "evidence": array.concat(request.evidence_ids, begin.evidence_ids)}
]

has_control_flow_node(operation) if {
	_ := control_flow_node_for_operation(operation)
}

external_requests(begin) := requests if {
	begin_function := operation_function_id(begin)
	requests := [request |
		some request in input.facts
		request.kind == "network.request"
		request.certainty == "exact"
		operation_function_id(request) == begin_function
	]
}

transaction_end_blocks(begin) := blocks if {
	blocks := {block |
		some outcome in input.facts
		outcome.kind in {"transaction.commit", "transaction.rollback"}
		begin.subject in outcome.related
		block := control_flow_node_for_operation(outcome)
	}
}

control_flow_node_for_operation(operation) := block if {
	block_id := object.get(operation.attributes.codepolicy, "control_flow_block_id", "")
	block_id != ""
	some node_id in object.keys(input.nodes)
	node := input.nodes[node_id]
	node.kind == "language_specific.go_basic_block"
	node.name == block_id
	block := node.id
}

control_flow_node_for_operation(operation) := block if {
	block := object.get(operation.attributes.codepolicy, "control_flow_block_id", "")
	block != ""
	node := input.nodes[block]
	object.get(node.attributes.typescript, "block_id", "") != ""
}

operation_function_id(operation) := id if {
	node := input.nodes[operation.subject]
	id := object.get(node.attributes.go, "caller", "")
	id != ""
}

operation_function_id(operation) := id if {
	node := input.nodes[operation.subject]
	id := object.get(node.attributes.typescript, "caller", "")
	id != ""
}

control_flow_graph(function_id, excluded) := graph if {
	cfg_nodes := {node.id |
		some node_id in object.keys(input.nodes)
		node := input.nodes[node_id]
		is_control_flow_node(node)
		control_flow_function_id(node) == function_id
		not excluded[node.id]
	}
	edge_graph := {source: destinations |
		some edge in input.edges
		edge.kind == "flows_to"
		cfg_edge_kind(edge) != ""
		cfg_edge_kind(edge) != "dominates"
		from := input.nodes[edge.from]
		to := input.nodes[edge.to]
		is_control_flow_node(from)
		is_control_flow_node(to)
		control_flow_function_id(from) == function_id
		control_flow_function_id(to) == function_id
		not excluded[edge.from]
		not excluded[edge.to]
		source := edge.from
		destinations := {candidate.to |
			some candidate in input.edges
			candidate.kind == "flows_to"
			cfg_edge_kind(candidate) != ""
			cfg_edge_kind(candidate) != "dominates"
			next_from := input.nodes[candidate.from]
			next_to := input.nodes[candidate.to]
			is_control_flow_node(next_from)
			is_control_flow_node(next_to)
			control_flow_function_id(next_from) == function_id
			control_flow_function_id(next_to) == function_id
			candidate.from == source
			not excluded[candidate.from]
			not excluded[candidate.to]
		}
	}
	graph := {node_id: object.get(edge_graph, node_id, {}) | some node_id in cfg_nodes}
}

cfg_edge_kind(edge) := kind if {
	kind := object.get(edge.attributes.go, "control_flow_kind", "")
}

cfg_edge_kind(edge) := kind if {
	kind := object.get(edge.attributes.typescript, "control_flow_kind", "")
}

is_control_flow_node(node) if {
	node.kind == "language_specific.go_basic_block"
}

is_control_flow_node(node) if {
	object.get(node.attributes.typescript, "block_id", "") != ""
}

control_flow_function_id(node) := id if {
	id := object.get(node.attributes.go, "function_id", "")
	id != ""
}

control_flow_function_id(node) := id if {
	id := object.get(node.attributes.typescript, "function_id", "")
	id != ""
}

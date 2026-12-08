package codepolicy.database.db10

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some operation in required_updates
	operation.kind == "database.write"
	operation.certainty == "exact"
	not has_exclusive_protection(operation)
	not protection_analysis_incomplete(operation)
	finding := {"message": "database update is not protected by an exclusive lock", "subject": operation.subject, "related": [operation_function_node(operation)], "evidence": array.concat(operation.evidence_ids, classification_evidence(operation_function_node(operation)))}
]

unknowns := array.concat(unresolved_updates, unresolved_query_effects)

unresolved_updates := [finding |
	some operation in required_updates
	operation.kind == "database.write"
	operation_needs_unknown(operation)
	finding := {"message": "exclusive lock protection for this database update cannot be established", "reason": "database operation or lock control-flow evidence is incomplete", "subject": operation.subject, "evidence": operation.evidence_ids}
]

unresolved_query_effects := [finding |
	some operation in required_updates
	operation.kind == "database.query"
	finding := {"message": "dynamic SQL may update data, so its exclusive lock requirement cannot be determined", "reason": "use a statically recognizable update statement or provide a supported lock-protected operation", "subject": operation.subject, "evidence": operation.evidence_ids}
]

required_updates := [operation |
	some operation in input.facts
	operation.kind in {"database.write", "database.query"}
	function_requires_exclusive_lock(operation)
]

function_requires_exclusive_lock(operation) if {
	function_node := operation_function_node(operation)
	object.get(input.nodes[function_node].attributes.codepolicy, "requires_exclusive_lock", "") == "true"
}

function_requires_exclusive_lock(operation) if {
	callback_node := operation_function_node(operation)
	some lock in input.facts
	lock.kind == "lock.acquire"
	lock_operation := input.nodes[lock.subject]
	object.get(lock.attributes.codepolicy, "lock_callback_resolution", "") == "exact"
	callback_node in lock.related
	lock_function_id := object.get(lock_operation.attributes.go, "caller", object.get(lock_operation.attributes.typescript, "caller", ""))
function_node := function_node_for_declaration(lock_function_id)
	object.get(function_node.attributes.codepolicy, "requires_exclusive_lock", "") == "true"
}

has_exclusive_protection(operation) if {
	go_lock_protects_operation(operation)
}

has_exclusive_protection(operation) if {
	typescript_lock_protects_operation(operation)
}

go_lock_protects_operation(operation) if {
	write_function_id := object.get(input.nodes[operation.subject].attributes.go, "caller", "")
	some acquire in input.facts
	acquire.kind == "lock.acquire"
	acquire.certainty == "exact"
	object.get(acquire.attributes.codepolicy, "lock_mode", "") == "write"
	lock_operation := input.nodes[acquire.subject]
	object.get(lock_operation.attributes.go, "caller", "") == write_function_id
	acquire_block := control_flow_node(acquire.subject)
	write_block := control_flow_node(operation.subject)
	acquire_block != write_block
	function_node := function_node_for_declaration(write_function_id)
	entry_id := object.get(function_node.attributes.go, "ssa_entry_block", "")
	entry_block := control_flow_node_for_id(entry_id)
	full_cfg := go_control_flow_graph(write_function_id, "")
	entry_reachable := graph.reachable(full_cfg, {entry_block})
	acquire_block in entry_reachable
	cfg_without_acquire := go_control_flow_graph(write_function_id, acquire_block)
	not graph_reaches(cfg_without_acquire, entry_block, write_block)
	some release_id in acquire.related
	some release in input.facts
	release.subject == release_id
	release.kind == "lock.release"
	release.certainty == "exact"
	object.get(release.attributes.codepolicy, "lock_mode", "") == "write"
	release_scope_proven(acquire, release, write_block, function_node)
}

operation_needs_unknown(operation) if {
	operation.certainty != "exact"
}

operation_needs_unknown(operation) if {
	protection_analysis_incomplete(operation)
}

release_after_write(release, write_block, function_node) if {
	release_block := control_flow_node(release.subject)
	function_id := object.get(function_node.attributes.go, "declaration_id", "")
	exits := object.get(function_node.attributes.go, "ssa_exit_blocks", [])
	exit_nodes := {control_flow_node_for_id(exit_id) | some exit_id in exits}
	count(exits) > 0
	count(exit_nodes) > 0
	reverse_cfg_without_release := reverse_go_control_flow_graph(function_id, release_block)
	not graph_reaches_any(reverse_cfg_without_release, exit_nodes, write_block)
}

graph_reaches(cfg_map, from, to) if {
	to in graph.reachable(cfg_map, {from})
}

graph_reaches_any(cfg_map, starts, to) if {
	to in graph.reachable(cfg_map, starts)
}

release_scope_proven(acquire, release, _, _) if {
	deferred_release_covers_write(acquire, release)
}

release_scope_proven(_, release, write_block, function_node) if {
	release_after_write(release, write_block, function_node)
}

deferred_release_covers_write(acquire, release) if {
	object.get(input.nodes[release.subject].attributes.go, "call_kind", "") == "defer"
	object.get(acquire.attributes.codepolicy, "release_guarantee", "") == "all_exit_paths"
}

typescript_lock_protects_operation(operation) if {
	callback_node := operation_function_node(operation)
	some lock in input.facts
	lock.kind == "lock.acquire"
	lock.certainty == "exact"
	object.get(lock.attributes.codepolicy, "lock_mode", "") == "write"
	object.get(lock.attributes.codepolicy, "lock_callback_resolution", "") == "exact"
	callback_node in lock.related
}

protection_analysis_incomplete(operation) if {
	some coverage in input.coverage
	coverage.feature == "semantic_operations"
	coverage.scope == "repository"
	coverage.status != "complete"
}

protection_analysis_incomplete(operation) if {
	some coverage in input.coverage
	coverage.feature == "control_flow"
	coverage.scope == "repository"
	coverage.status != "complete"
}

control_flow_node(operation_id) := node_id if {
	block_id := object.get(input.nodes[operation_id].attributes.codepolicy, "control_flow_block_id", "")
	block_id != ""
	some node_id in object.keys(input.nodes)
	node := input.nodes[node_id]
	node.kind == "language_specific.go_basic_block"
	node.name == block_id
}

go_control_flow_graph(function_id, excluded) := graph if {
	graph := {source: destinations |
		some edge in input.edges
		edge.kind == "flows_to"
		object.get(edge.attributes.go, "control_flow_kind", "") != "dominates"
		from := input.nodes[edge.from]
		to := input.nodes[edge.to]
		from.kind == "language_specific.go_basic_block"
		to.kind == "language_specific.go_basic_block"
		object.get(from.attributes.go, "function_id", "") == function_id
		object.get(to.attributes.go, "function_id", "") == function_id
		edge.from != excluded
		edge.to != excluded
		source := edge.from
		destinations := {candidate.to |
			some candidate in input.edges
			candidate.kind == "flows_to"
			object.get(candidate.attributes.go, "control_flow_kind", "") != "dominates"
			candidate.from == source
			candidate.from != excluded
			candidate.to != excluded
			candidate_target := input.nodes[candidate.to]
			candidate_target.kind == "language_specific.go_basic_block"
			object.get(candidate_target.attributes.go, "function_id", "") == function_id
		}
	}
}

reverse_go_control_flow_graph(function_id, excluded) := graph if {
	graph := {source: destinations |
		some edge in input.edges
			edge.kind == "flows_to"
		object.get(edge.attributes.go, "control_flow_kind", "") != "dominates"
		from := input.nodes[edge.from]
		to := input.nodes[edge.to]
		from.kind == "language_specific.go_basic_block"
		to.kind == "language_specific.go_basic_block"
		object.get(from.attributes.go, "function_id", "") == function_id
		object.get(to.attributes.go, "function_id", "") == function_id
		edge.from != excluded
		edge.to != excluded
		source := edge.to
		destinations := {candidate.from |
			some candidate in input.edges
			candidate.kind == "flows_to"
			object.get(candidate.attributes.go, "control_flow_kind", "") != "dominates"
			candidate.to == source
			candidate.from != excluded
			candidate.to != excluded
			candidate_source := input.nodes[candidate.from]
			candidate_source.kind == "language_specific.go_basic_block"
			object.get(candidate_source.attributes.go, "function_id", "") == function_id
		}
	}
}

control_flow_node_for_id(block_id) := node_id if {
	block_id != ""
	some node_id in object.keys(input.nodes)
	node := input.nodes[node_id]
	node.kind == "language_specific.go_basic_block"
	node.name == block_id
}

operation_function_node(operation) := node_id if {
	some edge in input.edges
	edge.kind == "contains"
	edge.to == operation.subject
	node := input.nodes[edge.from]
	node.kind == "function"
	node_id := node.id
}

function_node_for_declaration(declaration_id) := node if {
	some node_id in object.keys(input.nodes)
	node := input.nodes[node_id]
	node.kind == "function"
	object.get(object.get(node.attributes, "go", {}), "declaration_id", object.get(object.get(node.attributes, "typescript", {}), "declaration_id", "")) == declaration_id
}

classification_evidence(function_node_id) := evidence if {
	some fact in input.facts
	fact.kind == "classification.declared"
	fact.subject == function_node_id
	object.get(fact.attributes.codepolicy, "key", "") == "requires_exclusive_lock"
	evidence := fact.evidence_ids
}

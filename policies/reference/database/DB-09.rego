package codepolicy.database.db09

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some fact in sql_operations
	some query_edge in input.edges
	query_edge.kind == "flows_to"
	query_edge.to == fact.subject
	is_sql_query_edge(query_edge)
	query_value := input.nodes[query_edge.from]
	source := untrusted_query_source(query_value)
	finding := {"message": "classified untrusted input flows into a dynamically constructed SQL query", "subject": fact.subject, "related": [source.function_id], "evidence": array.concat(fact.evidence_ids, source.evidence_ids)}
]

unknowns := [finding |
	some fact in sql_operations
	object.get(fact.attributes.codepolicy, "database_query_resolution", "unknown") != "literal"
	not has_untrusted_query_source(fact.subject)
	finding := {"message": "SQL query input safety cannot be established", "reason": "the query is dynamic or its input flow is not resolved; use a literal query with bind parameters or classify and analyze the source", "subject": fact.subject, "evidence": fact.evidence_ids}
]

sql_operations := [fact |
	some fact in input.facts
	fact.kind in {"database.read", "database.write", "database.query"}
	is_raw_sql_operation(fact)
]

is_raw_sql_operation(fact) if {
	pkg := object.get(fact.attributes.codepolicy, "package", "")
	pkg in {"database/sql", "github.com/jmoiron/sqlx"}
}

is_raw_sql_operation(fact) if {
	module := object.get(fact.attributes.codepolicy, "module", "")
	symbol := object.get(fact.attributes.codepolicy, "symbol", "")
	module in {"pg", "mysql", "mysql2", "sequelize", "knex"}
	symbol in {"query", "execute", "raw"}
}

has_untrusted_query_source(operation_id) if {
	some edge in input.edges
	edge.kind == "flows_to"
	edge.to == operation_id
	is_sql_query_edge(edge)
	query_value := input.nodes[edge.from]
	source := untrusted_query_source(query_value)
	source.function_id != ""
}

untrusted_query_source(query_value) := source if {
	parameter_is_untrusted(query_value)
	source := untrusted_source(query_value)
}

untrusted_query_source(query_value) := source if {
	some flow in input.edges
	flow.kind == "flows_to"
	flow.to == query_value.id
	edge_flow_kind(flow) in {"value.transform", "value.merge", "call.return", "closure.capture", "assignment", "binary_operation"}
	some source_flow in input.edges
	source_flow.kind == "flows_to"
	source_flow.to == flow.from
	edge_flow_kind(source_flow) in {"value.transform", "value.merge", "call.return", "closure.capture", "assignment", "binary_operation"}
	parameter := input.nodes[source_flow.from]
	parameter_is_untrusted(parameter)
	source := untrusted_source(parameter)
}

edge_flow_kind(edge) := kind if {
	kind := object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", object.get(object.get(edge.attributes, "typescript", {}), "data_flow_kind", ""))
}

parameter_is_untrusted(value) if {
	value_kind(value) == "parameter"
	function := input.nodes[function_node_id(value)]
	object.get(function.attributes.codepolicy, "untrusted_input", "") == "true"
}

value_kind(value) := kind if {
	kind := object.get(object.get(value.attributes, "go", {}), "value_kind", object.get(object.get(value.attributes, "typescript", {}), "value_kind", ""))
}

function_node_id(value) := node_id if {
	function_id := object.get(object.get(value.attributes, "go", {}), "function_id", object.get(object.get(value.attributes, "typescript", {}), "function_id", ""))
	function_id != ""
	some node_id in object.keys(input.nodes)
	node := input.nodes[node_id]
	object.get(object.get(node.attributes, "go", {}), "declaration_id", object.get(object.get(node.attributes, "typescript", {}), "declaration_id", "")) == function_id
}

untrusted_source(value) := source if {
	function := input.nodes[function_node_id(value)]
	source := {"function_id": function.id, "evidence_ids": function.evidence_ids}
}

is_sql_query_edge(edge) if {
	object.get(object.get(edge.attributes, "go", {}), "sql_query_input", false) == true
}

is_sql_query_edge(edge) if {
	object.get(object.get(edge.attributes, "typescript", {}), "sql_query_input", false) == true
}

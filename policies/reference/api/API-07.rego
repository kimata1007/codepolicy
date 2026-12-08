package codepolicy.api.api07

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some route_fact in input.facts
	route_fact.kind == "api.route"
	route := input.nodes[route_fact.subject]
	route_attributes := object.get(route.attributes, "codepolicy", {})
	object.get(route_attributes, "resolution", object.get(route_attributes, "request_resolution", "")) == "exact"
	method := object.get(route_attributes, "method", "")
	some handler_id in route_fact.related
	handler := input.nodes[handler_id]
	forbidden_methods := split(object.get(object.get(handler.attributes, "codepolicy", {}), "db_write_forbidden_methods", ""), ",")
	some forbidden_method in forbidden_methods
	forbidden_method == method
	reachable := graph.reachable(call_graph, {handler_id})
	some write_fact in input.facts
	write_fact.kind == "database.write"
	operation := input.nodes[write_fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner_edge.from in reachable
	finding := {
		"message": sprintf("%s route reaches a database write", [method]),
		"subject": operation.id,
		"related": [route.id, handler_id],
		"evidence": array.concat(array.concat(route_fact.evidence_ids, write_fact.evidence_ids), operation.evidence_ids),
	}
]

unresolved_routes := [finding |
	some route_fact in input.facts
	route_fact.kind == "api.route"
	route := input.nodes[route_fact.subject]
	route_attributes := object.get(route.attributes, "codepolicy", {})
	object.get(route_attributes, "resolution", object.get(route_attributes, "request_resolution", "")) != "exact"
	finding := {
		"message": "HTTP method and handler cannot be resolved for the database-write restriction",
		"subject": route.id,
		"reason": "the route method or implementation is unresolved",
		"evidence": route_fact.evidence_ids,
	}
]

unresolved_calls := [finding |
	some route_fact in input.facts
	route_fact.kind == "api.route"
	route := input.nodes[route_fact.subject]
	object.get(object.get(route.attributes, "codepolicy", {}), "resolution", object.get(object.get(route.attributes, "codepolicy", {}), "request_resolution", "")) == "exact"
	method := object.get(object.get(route.attributes, "codepolicy", {}), "method", "")
	some handler_id in route_fact.related
	handler := input.nodes[handler_id]
	forbidden_methods := split(object.get(object.get(handler.attributes, "codepolicy", {}), "db_write_forbidden_methods", ""), ",")
	some forbidden_method in forbidden_methods
	forbidden_method == method
	reachable := graph.reachable(call_graph, {handler_id})
	some call_fact in input.facts
	call_fact.kind == "call.unresolved"
	call_fact.subject in reachable
	finding := {
		"message": sprintf("an unresolved call from the %s route may perform a database write", [method]),
		"subject": call_fact.subject,
		"related": [route.id],
		"reason": "the call target cannot be analyzed for database effects",
		"evidence": array.concat(route_fact.evidence_ids, call_fact.evidence_ids),
	}
]

unresolved_database_queries := [finding |
	some route_fact in input.facts
	route_fact.kind == "api.route"
	route := input.nodes[route_fact.subject]
	object.get(object.get(route.attributes, "codepolicy", {}), "resolution", object.get(object.get(route.attributes, "codepolicy", {}), "request_resolution", "")) == "exact"
	method := object.get(object.get(route.attributes, "codepolicy", {}), "method", "")
	some handler_id in route_fact.related
	handler := input.nodes[handler_id]
	forbidden_methods := object.get(object.get(handler.attributes, "codepolicy", {}), "db_write_forbidden_methods", [])
	some forbidden_method in forbidden_methods
	forbidden_method == method
	reachable := graph.reachable(call_graph, {handler_id})
	some query_fact in input.facts
	query_fact.kind == "database.query"
	operation := input.nodes[query_fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner_edge.from in reachable
	finding := {
		"message": sprintf("database query in the %s route has an unresolved read/write effect", [method]),
		"subject": operation.id,
		"related": [route.id],
		"reason": "the query form does not establish whether it updates data",
		"evidence": array.concat(route_fact.evidence_ids, query_fact.evidence_ids),
	}
]

possible_dispatch := [finding |
	some route_fact in input.facts
	route_fact.kind == "api.route"
	route := input.nodes[route_fact.subject]
	object.get(object.get(route.attributes, "codepolicy", {}), "resolution", object.get(object.get(route.attributes, "codepolicy", {}), "request_resolution", "")) == "exact"
	method := object.get(object.get(route.attributes, "codepolicy", {}), "method", "")
	some handler_id in route_fact.related
	handler := input.nodes[handler_id]
	forbidden_methods := object.get(object.get(handler.attributes, "codepolicy", {}), "db_write_forbidden_methods", [])
	some forbidden_method in forbidden_methods
	forbidden_method == method
	reachable := graph.reachable(call_graph, {handler_id})
	some edge in input.edges
	edge.kind == "calls"
	edge.certainty != "exact"
	edge.from in reachable
	finding := {
		"message": sprintf("possible call from the %s route may reach a database write", [method]),
		"subject": edge.id,
		"related": [route.id],
		"reason": "possible call targets do not establish the complete database effect set",
		"evidence": array.concat(route_fact.evidence_ids, edge.evidence_ids),
	}
]

unknowns := array.concat(array.concat(array.concat(unresolved_routes, unresolved_calls), unresolved_database_queries), possible_dispatch)

call_graph := {source: destinations |
	some edge in input.edges
	edge.kind == "calls"
	edge.certainty == "exact"
	source := edge.from
	destinations := {candidate.to |
		some candidate in input.edges
		candidate.kind == "calls"
		candidate.certainty == "exact"
		candidate.from == source
	}
}

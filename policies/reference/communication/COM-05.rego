package codepolicy.communication.com05

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some fact in input.facts
	fact.kind == "network.request"
	fact.certainty == "exact"
	request := input.nodes[fact.subject]
	requester := request_owner(request.id)
	requester.kind == "function"
	destination := object.get(object.get(request.attributes, "codepolicy", {}), "destination_component", "")
	destination != ""
	some source in input.nodes
	source.kind == "function"
	source.id != requester.id
	forbidden := split(object.get(object.get(source.attributes, "codepolicy", {}), "forbidden_destinations", ""), ",")
	object.get(object.get(source.attributes, "codepolicy", {}), "communication_governed", "") == "true"
	destination in forbidden
	requester.id in graph.reachable(call_graph, {source.id})
	finding := {"message": "indirect call path reaches a component forbidden by its source communication policy", "subject": request.id, "related": [source.id, requester.id], "evidence": array.concat(fact.evidence_ids, request.evidence_ids)}
]

unknowns := array.concat(unresolved_requests, array.concat(unclassified_destinations, unresolved_calls))

unresolved_requests := [finding |
	some fact in input.facts
	fact.kind == "network.request"
	fact.certainty != "exact"
	request := input.nodes[fact.subject]
	requester := request_owner(request.id)
	governed_ancestor(requester)
	finding := {"message": "indirect communication cannot be checked against the source component policy", "reason": "the request operation is not exact", "subject": request.id, "evidence": fact.evidence_ids}
]

unclassified_destinations := [finding |
	some fact in input.facts
	fact.kind == "network.request"
	request := input.nodes[fact.subject]
	requester := request_owner(request.id)
	governed_ancestor(requester)
	object.get(object.get(request.attributes, "codepolicy", {}), "destination_component", "") == ""
	finding := {"message": "indirect communication destination cannot be checked", "reason": "classify the request destination component", "subject": request.id, "evidence": fact.evidence_ids}
]

unresolved_calls := [finding |
	some edge in input.edges
	edge.kind == "calls"
	edge.certainty != "exact"
	some source in input.nodes
	source.kind == "function"
	object.get(object.get(source.attributes, "codepolicy", {}), "communication_governed", "") == "true"
	object.get(object.get(source.attributes, "codepolicy", {}), "forbidden_destinations", "") != ""
	edge.from in graph.reachable(call_graph, {source.id})
	finding := {"message": "an unresolved call may reach an indirect forbidden communication", "reason": "the call target is not resolved exactly", "subject": edge.id, "related": [source.id, edge.from], "evidence": edge.evidence_ids}
]

governed_ancestor(requester) if {
	some source in input.nodes
	source.kind == "function"
	source.id != requester.id
	object.get(object.get(source.attributes, "codepolicy", {}), "communication_governed", "") == "true"
	object.get(object.get(source.attributes, "codepolicy", {}), "forbidden_destinations", "") != ""
	requester.id in graph.reachable(call_graph, {source.id})
}

request_owner(operation_id) := owner if {
	some edge in input.edges
	edge.kind == "contains"
	edge.to == operation_id
	owner := input.nodes[edge.from]
}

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

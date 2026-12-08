package codepolicy.communication.com06

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some fact in input.facts
	fact.kind == "network.request"
	fact.certainty == "exact"
	request := input.nodes[fact.subject]
	requester := request_owner(request.id)
	some source in input.nodes
	source.kind == "function"
	required_client := object.get(object.get(source.attributes, "codepolicy", {}), "required_external_client", "")
	required_client != ""
	reaches(source.id, requester.id)
	actual_client := object.get(object.get(requester.attributes, "codepolicy", {}), "external_client", "")
	actual_client != ""
	actual_client != required_client
	finding := {"message": "external request bypasses the designated client", "subject": request.id, "related": [source.id, requester.id], "evidence": array.concat(fact.evidence_ids, request.evidence_ids)}
]

unknowns := array.concat(unclassified_clients, array.concat(unresolved_requests, unresolved_calls))

unclassified_clients := [finding |
	some fact in input.facts
	fact.kind == "network.request"
	request := input.nodes[fact.subject]
	requester := request_owner(request.id)
	some source in input.nodes
	source.kind == "function"
	object.get(object.get(source.attributes, "codepolicy", {}), "required_external_client", "") != ""
	reaches(source.id, requester.id)
	object.get(object.get(requester.attributes, "codepolicy", {}), "external_client", "") == ""
	finding := {"message": "external request client cannot be checked", "reason": "classify the function performing the request with external_client", "subject": request.id, "related": [source.id, requester.id], "evidence": fact.evidence_ids}
]

unresolved_requests := [finding |
	some fact in input.facts
	fact.kind == "network.request"
	fact.certainty != "exact"
	request := input.nodes[fact.subject]
	requester := request_owner(request.id)
	some source in input.nodes
	source.kind == "function"
	object.get(object.get(source.attributes, "codepolicy", {}), "required_external_client", "") != ""
	reaches(source.id, requester.id)
	finding := {"message": "external request client cannot be checked", "reason": "the request operation is not exact", "subject": request.id, "related": [source.id, requester.id], "evidence": fact.evidence_ids}
]

unresolved_calls := [finding |
	some edge in input.edges
	edge.kind == "calls"
	edge.certainty != "exact"
	some source in input.nodes
	source.kind == "function"
	object.get(object.get(source.attributes, "codepolicy", {}), "required_external_client", "") != ""
	edge.from in graph.reachable(call_graph, {source.id})
	finding := {"message": "an unresolved call may bypass the designated external client", "reason": "the call target is not resolved exactly", "subject": edge.id, "related": [source.id, edge.from], "evidence": edge.evidence_ids}
]

request_owner(operation_id) := owner if {
	some edge in input.edges
	edge.kind == "contains"
	edge.to == operation_id
	owner := input.nodes[edge.from]
}

reaches(source, target) if {
	source == target
}

reaches(source, target) if {
	target in graph.reachable(call_graph, {source})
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

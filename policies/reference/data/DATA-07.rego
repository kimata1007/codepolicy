package codepolicy.data.data07

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some fact in input.facts
	fact.kind == "cache.write"
	fact.certainty == "exact"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "sensitive_cache_data", "") == "true"
	finding := {"message": "classified sensitive data is written to a cache", "subject": operation.id, "related": [owner.id], "evidence": fact.evidence_ids}
]

unknowns := array.concat(cache_flow_unknowns, unresolved_cache_calls)

cache_flow_unknowns := [finding |
	some fact in input.facts
	fact.kind == "cache.write"
	operation := input.nodes[fact.subject]
	some owner_edge in input.edges
	owner_edge.kind == "contains"
	owner_edge.to == operation.id
	owner := input.nodes[owner_edge.from]
	object.get(object.get(owner.attributes, "codepolicy", {}), "sensitive_cache_data", "") == "true"
	fact.certainty != "exact"
	finding := {"message": "sensitive cache storage cannot be ruled out", "subject": operation.id, "reason": "the cache write target or operation cannot be established exactly", "evidence": fact.evidence_ids}
]

unresolved_cache_calls := [finding |
	some fact in input.facts
	fact.kind == "call.unresolved"
	owner := input.nodes[fact.subject]
	object.get(object.get(owner.attributes, "codepolicy", {}), "sensitive_cache_data", "") == "true"
	finding := {"message": "sensitive cache storage cannot be ruled out", "subject": owner.id, "reason": "the classified function contains a call whose target is unresolved", "evidence": fact.evidence_ids}
]


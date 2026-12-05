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
	has_direct_parameter_flow(operation)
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
	not has_direct_parameter_flow(operation)
	finding := {"message": "sensitive cache storage cannot be ruled out", "subject": operation.id, "reason": "the classified value may reach the cache through a transformation or indirect flow not proven by current Go analysis", "evidence": fact.evidence_ids}
]

unresolved_cache_calls := [finding |
	some fact in input.facts
	fact.kind == "call.unresolved"
	owner := input.nodes[fact.subject]
	object.get(object.get(owner.attributes, "codepolicy", {}), "sensitive_cache_data", "") == "true"
	finding := {"message": "sensitive cache storage cannot be ruled out", "subject": owner.id, "reason": "the classified function contains a call whose target is unresolved", "evidence": fact.evidence_ids}
]

has_direct_parameter_flow(operation) if {
	ssa_id := object.get(object.get(operation.attributes, "codepolicy", {}), "ssa_operation_id", "")
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "direct_call_argument"
	call_block := input.nodes[edge.to]
	call_block.name == ssa_id
	value := input.nodes[edge.from]
	object.get(object.get(value.attributes, "go", {}), "value_kind", "") == "parameter"
}

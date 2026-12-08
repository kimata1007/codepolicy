package codepolicy.database.db08

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some operation in database_operations
	operation.certainty == "exact"
	table := object.get(operation.attributes.codepolicy, "table_name", "")
	table != ""
	owner_node := declared_table_owner_nodes(table)[_]
	key := sprintf("table_owner_%s", [table])
	owner := object.get(input.nodes[owner_node].attributes.codepolicy, key, "")
	component := operation_component(operation.subject)
	component != ""
	component != owner
	some owner_fact in input.facts
	owner_fact.kind == "classification.declared"
	owner_fact.subject == owner_node
	owner_fact.attributes.codepolicy.key == key
	evidence := array.concat(operation.evidence_ids, owner_fact.evidence_ids)
	finding := {"message": "database operation accesses a table owned by another component", "subject": operation.subject, "related": [owner_node], "evidence": evidence}
]

unknowns := array.concat(array.concat(unresolved_ownership, unresolved_operations), unresolved_component)

unresolved_ownership := [finding |
	some operation in database_operations
	operation.certainty == "exact"
	table := object.get(operation.attributes.codepolicy, "table_name", "")
	table != ""
	object.get(operation.attributes.codepolicy, "table_resolution", "unknown") == "exact"
	count(declared_table_owner_nodes(table)) != 1
	finding := {"message": "database table ownership cannot be verified", "reason": sprintf("classify the accessed table owner (matches=%d, table=%s)", [count(declared_table_owner_nodes(table)), table]), "subject": operation.subject, "evidence": operation.evidence_ids}
]

unresolved_operations := [finding |
	some operation in input.facts
	operation.kind in {"database.read", "database.write", "database.query"}
	object.get(operation.attributes.codepolicy, "table_resolution", "unknown") != "exact"
	finding := {"message": "database table access cannot be resolved", "reason": "the operation or table target is unresolved", "subject": operation.subject, "evidence": operation.evidence_ids}
]

unresolved_component := [finding |
	some operation in database_operations
	operation.certainty == "exact"
	object.get(operation.attributes.codepolicy, "table_resolution", "unknown") == "exact"
	count(declared_table_owner_nodes(object.get(operation.attributes.codepolicy, "table_name", ""))) == 1
	operation_component(operation.subject) == ""
	finding := {"message": "database operation component cannot be classified", "reason": "classify the containing function component", "subject": operation.subject, "evidence": operation.evidence_ids}
]

database_operations := [operation |
	some operation in input.facts
	operation.kind in {"database.read", "database.write", "database.query"}
]

declared_table_owner_nodes(table) := nodes if {
	key := sprintf("table_owner_%s", [table])
nodes := {fact.subject | some fact in input.facts; fact.kind == "classification.declared"; object.get(fact.attributes.codepolicy, "key", "") == key; input.nodes[fact.subject].kind == "file"}
}

default operation_component(operation_id) := ""

operation_component(operation_id) := value if {
	some edge in input.edges
	edge.kind == "contains"
	edge.to == operation_id
	function := input.nodes[edge.from]
	value := object.get(function.attributes.codepolicy, "component", "")
}


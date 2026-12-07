package codepolicy.domain.dom01

import rego.v1
import future.keywords.or

result := {"violations": violations, "unknowns": unknowns}

go_violations := [finding |
	some owner_id
	owner := input.nodes[owner_id]
	owner.kind == "function"
	object.get(object.get(owner.attributes, "codepolicy", {}), "monetary_calculation", "") == "true"
	function_id := object.get(object.get(owner.attributes, "go", {}), "declaration_id", "")
	function_id != ""
	some value_id
	value := input.nodes[value_id]
	value.kind == "language_specific.go_value"
	object.get(object.get(value.attributes, "go", {}), "function_id", "") == function_id
	value_type := object.get(object.get(value.attributes, "go", {}), "type", "")
	contains(value_type, "float32") or contains(value_type, "float64")
	finding := {"message": "monetary calculation uses a floating-point value", "subject": value.id, "related": [owner.id], "evidence": value.evidence_ids}
]

violations := array.concat(go_violations, typescript_monetary_operations)

unknowns := array.concat(array.concat(custom_numeric_operations, missing_type_information), typescript_unknown_operations)

typescript_monetary_operations := [finding |
	some owner_id
	owner := input.nodes[owner_id]
	owner.kind == "function"
	object.get(object.get(owner.attributes, "codepolicy", {}), "monetary_calculation", "") == "true"
	some operation_id
	operation := input.nodes[operation_id]
	operation.kind == "operation"
	object.get(object.get(operation.attributes, "codepolicy", {}), "operation", "") == "domain.monetary_arithmetic"
	some edge in input.edges
	edge.kind == "contains"
	edge.from == owner.id
	edge.to == operation.id
	attributes := object.get(operation.attributes, "codepolicy", {})
	object.get(attributes, "type_resolution", "") == "exact"
	(object.get(attributes, "left_type", "") == "number" or
	 object.get(attributes, "right_type", "") == "number" or
	 object.get(attributes, "result_type", "") == "number")
	finding := {"message": "monetary calculation uses TypeScript number arithmetic", "subject": operation.id, "related": [owner.id], "evidence": operation.evidence_ids}
]

typescript_unknown_operations := [finding |
	some owner_id
	owner := input.nodes[owner_id]
	owner.kind == "function"
	object.get(object.get(owner.attributes, "codepolicy", {}), "monetary_calculation", "") == "true"
	some operation_id
	operation := input.nodes[operation_id]
	operation.kind == "operation"
	object.get(object.get(operation.attributes, "codepolicy", {}), "operation", "") == "domain.monetary_arithmetic"
	some edge in input.edges
	edge.kind == "contains"
	edge.from == owner.id
	edge.to == operation.id
	attributes := object.get(operation.attributes, "codepolicy", {})
	(object.get(attributes, "type_resolution", "") != "exact" or
	 object.get(attributes, "left_type", "") == "unknown" or
	 object.get(attributes, "right_type", "") == "unknown" or
	 object.get(attributes, "result_type", "") == "unknown")
	finding := {"message": "monetary arithmetic operand types cannot be established", "subject": operation.id, "related": [owner.id], "reason": "TypeScript inferred any or unknown for an arithmetic operand or result", "evidence": operation.evidence_ids}
]

custom_numeric_operations := [finding |
	some owner_id
	owner := input.nodes[owner_id]
	owner.kind == "function"
	object.get(object.get(owner.attributes, "codepolicy", {}), "monetary_calculation", "") == "true"
	function_id := object.get(object.get(owner.attributes, "go", {}), "declaration_id", "")
	function_id != ""
	some block_id
	block := input.nodes[block_id]
	block.kind == "language_specific.go_basic_block"
	object.get(object.get(block.attributes, "go", {}), "function_id", "") == function_id
	object.get(object.get(block.attributes, "go", {}), "kind", "") == "ssa.BinOp"
	some edge in input.edges
	edge.kind == "flows_to"
	edge.to == block.id
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "value.use"
	value := input.nodes[edge.from]
	value.kind == "language_specific.go_value"
	value_type := object.get(object.get(value.attributes, "go", {}), "type", "")
	contains(value_type, ".")
	not contains(value_type, "float32")
	not contains(value_type, "float64")
	finding := {"message": "monetary arithmetic uses a custom numeric type whose underlying representation is not modeled", "subject": block.id, "related": [owner.id], "reason": "the Go analysis does not expose the underlying type of this named value in the shared model", "evidence": block.evidence_ids}
]

missing_type_information := [finding |
	some owner_id
	owner := input.nodes[owner_id]
	owner.kind == "function"
	object.get(object.get(owner.attributes, "codepolicy", {}), "monetary_calculation", "") == "true"
	go_attributes := object.get(owner.attributes, "go", {})
	count(go_attributes) > 0
	go_type := object.get(go_attributes, "type", "")
	(go_type == "" or contains(go_type, "invalid type"))
	finding := {"message": "monetary value types cannot be established", "subject": owner.id, "reason": "the function's Go type information is unavailable or invalid", "evidence": owner.evidence_ids}
]

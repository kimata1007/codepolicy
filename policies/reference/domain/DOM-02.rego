package codepolicy.domain.dom02

import rego.v1
import future.keywords.or

result := {"violations": violations, "unknowns": unknowns}

go_violations := [finding |
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "field.store"
	value := input.nodes[edge.from]
	field := input.nodes[edge.to]
	owner_package := object.get(object.get(field.attributes, "go", {}), "field_owner_package", "")
	owner_type := object.get(object.get(field.attributes, "go", {}), "field_owner_type", "")
	owner_package != ""
	owner_type != ""
	some state_id
	state := input.nodes[state_id]
	state.kind == "type"
	state.name == owner_type
	object.get(object.get(state.attributes, "go", {}), "package_import_path", "") == owner_package
	object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_type", "") == "true"
	allowed_methods := object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_change_methods", "")
	allowed_methods != ""
	function_id := object.get(object.get(value.attributes, "go", {}), "function_id", "")
	some writer_id
	writer := input.nodes[writer_id]
	writer.kind == "method"
	object.get(object.get(writer.attributes, "go", {}), "declaration_id", "") == function_id
	not approved_method(allowed_methods, writer.name)
	finding := {"message": "domain state is modified outside a designated state-change method", "subject": field.id, "related": [state.id, writer.id], "evidence": array.concat(object.get(edge, "evidence_ids", []), object.get(field, "evidence_ids", []))}
]

typescript_state_write_violations := [finding |
	some operation_id
	operation := input.nodes[operation_id]
	operation.kind == "operation"
	attributes := object.get(operation.attributes, "codepolicy", {})
	object.get(attributes, "operation", "") == "domain.state_write"
	owner_type := object.get(attributes, "owner_type", "")
	owner_type != ""
	some state_id
	state := input.nodes[state_id]
	state.kind == "type"
	state.name == owner_type
	object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_type", "") == "true"
	allowed_methods := object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_change_methods", "")
	allowed_methods != ""
	writer := object.get(attributes, "writer", "")
	writer != ""
	not approved_method(allowed_methods, writer)
	finding := {"message": "domain state is modified outside a designated state-change method", "subject": operation.id, "related": [state.id], "evidence": operation.evidence_ids}
]

violations := array.concat(array.concat(go_violations, typescript_state_write_violations), [])

typescript_state_write_unknowns := [finding |
	some operation_id
	operation := input.nodes[operation_id]
	operation.kind == "operation"
	attributes := object.get(operation.attributes, "codepolicy", {})
	object.get(attributes, "operation", "") == "domain.state_write"
	owner_type := object.get(attributes, "owner_type", "")
	some state_id
	state := input.nodes[state_id]
	state.kind == "type"
	state.name == owner_type
	object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_type", "") == "true"
	allowed_methods := object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_change_methods", "")
	allowed_methods == "" or object.get(attributes, "owner_type_resolution", "") != "exact" or object.get(attributes, "field", "") == "" or object.get(attributes, "writer", "") == ""
	finding := {"message": "domain state write cannot be checked completely", "subject": operation.id, "related": [state.id], "reason": "state method configuration, field identity, owner type, or writer identity is unresolved", "evidence": operation.evidence_ids}
]

unknowns := array.concat(array.concat(missing_method_configuration, unresolved_writers), typescript_state_write_unknowns)

missing_method_configuration := [finding |
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "field.store"
	value := input.nodes[edge.from]
	field := input.nodes[edge.to]
	owner_package := object.get(object.get(field.attributes, "go", {}), "field_owner_package", "")
	owner_type := object.get(object.get(field.attributes, "go", {}), "field_owner_type", "")
	owner_package != ""
	owner_type != ""
	some state_id
	state := input.nodes[state_id]
	state.kind == "type"
	state.name == owner_type
	object.get(object.get(state.attributes, "go", {}), "package_import_path", "") == owner_package
	object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_type", "") == "true"
	object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_change_methods", "") == ""
	finding := {"message": "state type has no designated state-change method configuration", "subject": field.id, "related": [state.id], "reason": "declare domain_state_change_methods on the classified type so writes can be checked against the approved method set", "evidence": array.concat(object.get(edge, "evidence_ids", []), object.get(field, "evidence_ids", []))}
]

unresolved_writers := [finding |
	some edge in input.edges
	edge.kind == "flows_to"
	object.get(object.get(edge.attributes, "go", {}), "data_flow_kind", "") == "field.store"
	value := input.nodes[edge.from]
	field := input.nodes[edge.to]
	owner_package := object.get(object.get(field.attributes, "go", {}), "field_owner_package", "")
	owner_type := object.get(object.get(field.attributes, "go", {}), "field_owner_type", "")
	owner_package != ""
	owner_type != ""
	some state_id
	state := input.nodes[state_id]
	state.kind == "type"
	state.name == owner_type
	object.get(object.get(state.attributes, "go", {}), "package_import_path", "") == owner_package
	object.get(object.get(state.attributes, "codepolicy", {}), "domain_state_type", "") == "true"
	function_id := object.get(object.get(value.attributes, "go", {}), "function_id", "")
	not writer_exists(function_id)
	finding := {"message": "state write could not be linked to a method declaration", "subject": field.id, "related": [state.id], "reason": "method identity is unavailable in the shared model", "evidence": array.concat(object.get(edge, "evidence_ids", []), object.get(field, "evidence_ids", []))}
]

approved_method(methods, name) if {
	names := split(methods, ",")
	names[_] == name
}

writer_exists(function_id) if {
	some writer_id
	writer := input.nodes[writer_id]
	writer.kind == "method"
	object.get(object.get(writer.attributes, "go", {}), "declaration_id", "") == function_id
}

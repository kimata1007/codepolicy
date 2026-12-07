package codepolicy.domain.dom09

import rego.v1
import future.keywords.or

result := {"violations": violations, "unknowns": unknowns}

violations := array.concat(array.concat(unapproved_direct_construction, unapproved_factory_call), typescript_factory_violations)

unapproved_direct_construction := [finding |
	some operation_id
	operation := input.nodes[operation_id]
	object.get(object.get(operation.attributes, "codepolicy", {}), "operation", "") == "domain.object.create"
	some relation in input.edges
	relation.kind == "references"
	relation.from == operation.id
	type_node := input.nodes[relation.to]
	object.get(object.get(type_node.attributes, "codepolicy", {}), "domain_object_type", "") == "true"
	factories := object.get(object.get(type_node.attributes, "codepolicy", {}), "domain_object_factory_methods", "")
	factories != ""
	creator := object.get(object.get(operation.attributes, "codepolicy", {}), "creator", "")
	not allowed_factory(factories, creator)
	finding := {"message": "domain object is directly constructed outside a designated factory", "subject": operation.id, "related": [type_node.id], "evidence": array.concat(object.get(operation, "evidence_ids", []), object.get(type_node, "evidence_ids", []))}
]

unapproved_factory_call := [finding |
	some operation_id
	operation := input.nodes[operation_id]
	object.get(object.get(operation.attributes, "codepolicy", {}), "operation", "") == "domain.object.factory_call"
	some relation in input.edges
	relation.kind == "references"
	relation.from == operation.id
	type_node := input.nodes[relation.to]
	object.get(object.get(type_node.attributes, "codepolicy", {}), "domain_object_type", "") == "true"
	factories := object.get(object.get(type_node.attributes, "codepolicy", {}), "domain_object_factory_methods", "")
	factories != ""
	target := object.get(object.get(operation.attributes, "codepolicy", {}), "factory_target", "")
	target != ""
	not allowed_factory(factories, target)
	finding := {"message": "domain object is produced by a non-designated function", "subject": operation.id, "related": [type_node.id], "evidence": array.concat(object.get(operation, "evidence_ids", []), object.get(type_node, "evidence_ids", []))}
]

unknowns := array.concat(array.concat(missing_factory_configuration, array.concat(unresolved_construction_identity, unresolved_factory_target)), typescript_factory_unknowns)

missing_factory_configuration := [finding |
	some operation_id
	operation := input.nodes[operation_id]
	object.get(object.get(operation.attributes, "codepolicy", {}), "operation", "") in {"domain.object.create", "domain.object.factory_call"}
	some relation in input.edges
	relation.kind == "references"
	relation.from == operation.id
	type_node := input.nodes[relation.to]
	object.get(object.get(type_node.attributes, "codepolicy", {}), "domain_object_type", "") == "true"
	object.get(object.get(type_node.attributes, "codepolicy", {}), "domain_object_factory_methods", "") == ""
	finding := {"message": "domain object factories are not configured", "subject": operation.id, "related": [type_node.id], "reason": "declare domain_object_factory_methods on the classified type", "evidence": array.concat(object.get(operation, "evidence_ids", []), object.get(type_node, "evidence_ids", []))}
]

unresolved_construction_identity := [finding |
	some operation_id
	operation := input.nodes[operation_id]
	object.get(object.get(operation.attributes, "codepolicy", {}), "operation", "") in {"domain.object.create", "domain.object.factory_call"}
	object.get(object.get(operation.attributes, "codepolicy", {}), "resolution", "") != "exact"
	some relation in input.edges
	relation.kind == "references"
	relation.from == operation.id
	type_node := input.nodes[relation.to]
	object.get(object.get(type_node.attributes, "codepolicy", {}), "domain_object_type", "") == "true"
	finding := {"message": "domain object construction identity is unresolved", "subject": operation.id, "related": [type_node.id], "reason": "the Go type or enclosing source operation could not be resolved exactly", "evidence": array.concat(object.get(operation, "evidence_ids", []), object.get(type_node, "evidence_ids", []))}
]

unresolved_factory_target := [finding |
	some operation_id
	operation := input.nodes[operation_id]
	object.get(object.get(operation.attributes, "codepolicy", {}), "operation", "") == "domain.object.factory_call"
	some relation in input.edges
	relation.kind == "references"
	relation.from == operation.id
	type_node := input.nodes[relation.to]
	object.get(object.get(type_node.attributes, "codepolicy", {}), "domain_object_type", "") == "true"
	object.get(object.get(operation.attributes, "codepolicy", {}), "factory_target", "") == ""
	finding := {"message": "domain object producing call target is unresolved", "subject": operation.id, "related": [type_node.id], "reason": "the call must resolve to an exact designated factory function", "evidence": array.concat(object.get(operation, "evidence_ids", []), object.get(type_node, "evidence_ids", []))}
]


typescript_factory_violations := array.concat(typescript_unapproved_construction, typescript_unapproved_factory_call)

typescript_unapproved_construction := [finding |
	some operation_id
	operation := input.nodes[operation_id]
	object.get(object.get(operation.attributes, "codepolicy", {}), "operation", "") == "domain.object.create"
	some relation in input.edges
	relation.kind == "references"
	relation.from == operation.id
	type_node := input.nodes[relation.to]
	object.get(object.get(type_node.attributes, "codepolicy", {}), "domain_object_type", "") == "true"
	factories := object.get(object.get(type_node.attributes, "codepolicy", {}), "domain_object_factory_methods", "")
	factories != ""
	creator := object.get(object.get(operation.attributes, "codepolicy", {}), "creator", "")
	not allowed_factory(factories, creator)
	finding := {"message": "domain object is directly constructed outside a designated factory", "subject": operation.id, "related": [type_node.id], "evidence": array.concat(object.get(operation, "evidence_ids", []), object.get(type_node, "evidence_ids", []))}
]

typescript_unapproved_factory_call := [finding |
	some operation_id
	operation := input.nodes[operation_id]
	object.get(object.get(operation.attributes, "codepolicy", {}), "operation", "") == "domain.object.factory_call"
	some relation in input.edges
	relation.kind == "references"
	relation.from == operation.id
	type_node := input.nodes[relation.to]
	object.get(object.get(type_node.attributes, "codepolicy", {}), "domain_object_type", "") == "true"
	factories := object.get(object.get(type_node.attributes, "codepolicy", {}), "domain_object_factory_methods", "")
	factories != ""
	target := object.get(object.get(operation.attributes, "codepolicy", {}), "factory_target", "")
	target != ""
	not allowed_factory(factories, target)
	finding := {"message": "domain object is produced by a non-designated factory", "subject": operation.id, "related": [type_node.id], "evidence": array.concat(object.get(operation, "evidence_ids", []), object.get(type_node, "evidence_ids", []))}
]

typescript_factory_unknowns := array.concat(typescript_missing_factory_configuration, array.concat(typescript_unresolved_construction_identity, typescript_unresolved_factory_target))

typescript_missing_factory_configuration := [finding |
	some operation_id
	operation := input.nodes[operation_id]
	object.get(object.get(operation.attributes, "codepolicy", {}), "operation", "") in {"domain.object.create", "domain.object.factory_call"}
	some relation in input.edges
	relation.kind == "references"
	relation.from == operation.id
	type_node := input.nodes[relation.to]
	object.get(object.get(type_node.attributes, "codepolicy", {}), "domain_object_type", "") == "true"
	object.get(object.get(type_node.attributes, "codepolicy", {}), "domain_object_factory_methods", "") == ""
	finding := {"message": "domain object factories are not configured", "subject": operation.id, "related": [type_node.id], "reason": "declare domain_object_factory_methods on the classified type", "evidence": array.concat(object.get(operation, "evidence_ids", []), object.get(type_node, "evidence_ids", []))}
]

typescript_unresolved_construction_identity := [finding |
	some operation_id
	operation := input.nodes[operation_id]
	object.get(object.get(operation.attributes, "codepolicy", {}), "operation", "") in {"domain.object.create", "domain.object.factory_call"}
	object.get(object.get(operation.attributes, "codepolicy", {}), "resolution", "") != "exact"
	some relation in input.edges
	relation.kind == "references"
	relation.from == operation.id
	type_node := input.nodes[relation.to]
	object.get(object.get(type_node.attributes, "codepolicy", {}), "domain_object_type", "") == "true"
	finding := {"message": "domain object construction identity is unresolved", "subject": operation.id, "related": [type_node.id], "reason": "the constructed TypeScript type or enclosing source operation could not be resolved exactly", "evidence": array.concat(object.get(operation, "evidence_ids", []), object.get(type_node, "evidence_ids", []))}
]

typescript_unresolved_factory_target := [finding |
	some operation_id
	operation := input.nodes[operation_id]
	object.get(object.get(operation.attributes, "codepolicy", {}), "operation", "") == "domain.object.factory_call"
	some relation in input.edges
	relation.kind == "references"
	relation.from == operation.id
	type_node := input.nodes[relation.to]
	object.get(object.get(type_node.attributes, "codepolicy", {}), "domain_object_type", "") == "true"
	object.get(object.get(operation.attributes, "codepolicy", {}), "factory_target", "") == ""
	finding := {"message": "domain object producing call target is unresolved", "subject": operation.id, "related": [type_node.id], "reason": "the call must resolve to an exact designated factory method", "evidence": array.concat(object.get(operation, "evidence_ids", []), object.get(type_node, "evidence_ids", []))}
]

allowed_factory(methods, name) if {
	names := split(methods, ",")
	names[_] == name
}

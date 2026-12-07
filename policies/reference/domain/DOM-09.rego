package codepolicy.domain.dom09

import rego.v1
import future.keywords.or

result := {"violations": violations, "unknowns": unknowns}

typescript_factory_violations := array.concat(typescript_unowned_direct_construction, typescript_unowned_factory_call)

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

unknowns := array.concat(missing_factory_configuration, array.concat(unresolved_construction_identity, unresolved_factory_target))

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


typescript_unowned_direct_construction := [finding |
	some operation_id
	operation := input.nodes[operation_id]
	object.get(object.get(operation.attributes, "codepolicy", {}), "operation", "") == "domain.object.create"
	some relation in input.edges
	relation.kind == "references"
	relation.from == operation.id
	type_node := input.nodes[relation.to]
	object.get(object.get(type_node.attributes, "codepolicy", {}), "domain_object_type", "") == "true"
	factories := object.get(object.get(type_node.attributes, "codepolicy", {}), "domain_object_factory_methods", "")
	creator := object.get(object.get(operation.attributes, "codepolicy", {}), "creator", "")
	allowed_factory(factories, creator)
	codepolicy := object.get(operation.attributes, "codepolicy", {})
	creator_owner := object.get(codepolicy, "creator_owner_type", "")
	creator_static := object.get(codepolicy, "creator_static", false)
	creator_owner != type_node.id or creator_static != true
	finding := {"message": "TypeScript domain object construction is not inside a static factory on the classified type", "subject": operation.id, "related": [type_node.id], "reason": "the designated factory must be a static method owned by the constructed class", "evidence": array.concat(object.get(operation, "evidence_ids", []), object.get(type_node, "evidence_ids", []))}
]

typescript_unowned_factory_call := [finding |
	some operation_id
	operation := input.nodes[operation_id]
	object.get(object.get(operation.attributes, "codepolicy", {}), "operation", "") == "domain.object.factory_call"
	some relation in input.edges
	relation.kind == "references"
	relation.from == operation.id
	type_node := input.nodes[relation.to]
	object.get(object.get(type_node.attributes, "codepolicy", {}), "domain_object_type", "") == "true"
	factories := object.get(object.get(type_node.attributes, "codepolicy", {}), "domain_object_factory_methods", "")
	target := object.get(object.get(operation.attributes, "codepolicy", {}), "factory_target", "")
	allowed_factory(factories, target)
	codepolicy := object.get(operation.attributes, "codepolicy", {})
	factory_owner := object.get(codepolicy, "factory_owner_type", "")
	factory_static := object.get(codepolicy, "factory_static", false)
	factory_owner != type_node.id or factory_static != true
	finding := {"message": "TypeScript domain object factory call does not target a static factory on the classified type", "subject": operation.id, "related": [type_node.id], "reason": "the designated factory must be a static method declared by the constructed class", "evidence": array.concat(object.get(operation, "evidence_ids", []), object.get(type_node, "evidence_ids", []))}
]

allowed_factory(methods, name) if {
	names := split(methods, ",")
	names[_] == name
}

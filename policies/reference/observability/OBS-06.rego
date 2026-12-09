package codepolicy.observability.obs06

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

log_operations := [fact |
	some fact in input.facts
	fact.kind == "log.write"
]

violations := [finding |
	some fact in log_operations
	operation := input.nodes[fact.subject]
	writer := input.nodes[object.get(object.get(fact.attributes, "codepolicy", {}), "caller_function", "")]
	allowed := object.get(object.get(writer.attributes, "codepolicy", {}), "structured_logger_modules", "")
	allowed != ""
	module := logger_module(operation)
	module != ""
	not allowed_module(allowed, module)
	finding := {"message": "logging call uses a module outside the configured structured logger set", "subject": operation.id, "related": [writer.id], "evidence": fact.evidence_ids}
]

unknowns := array.concat(unconfigured, unresolved_module)

unconfigured := [finding |
	some fact in log_operations
	operation := input.nodes[fact.subject]
	writer := input.nodes[object.get(object.get(fact.attributes, "codepolicy", {}), "caller_function", "")]
	allowed := object.get(object.get(writer.attributes, "codepolicy", {}), "structured_logger_modules", "")
	allowed == ""
	finding := {"message": "structured logger configuration or operation module is unresolved", "reason": "classify the containing function with structured_logger_modules and use a recognized logging operation", "subject": operation.id, "related": [writer.id], "evidence": fact.evidence_ids}
]

unresolved_module := [finding |
	some fact in log_operations
	operation := input.nodes[fact.subject]
	writer := input.nodes[object.get(object.get(fact.attributes, "codepolicy", {}), "caller_function", "")]
	object.get(object.get(writer.attributes, "codepolicy", {}), "structured_logger_modules", "") != ""
	logger_module(operation) == ""
	finding := {"message": "logging call module is unresolved", "reason": "the analyzer could not identify the logger for this call", "subject": operation.id, "related": [writer.id], "evidence": fact.evidence_ids}
]

logger_module(operation) := module if {
	module := object.get(object.get(operation.attributes, "codepolicy", {}), "module", "")
	module != ""
} else := module if {
	module := object.get(object.get(operation.attributes, "codepolicy", {}), "package", "")
	module != ""
}

allowed_module(allowed, module) if {
	modules := split(allowed, ",")
	modules[_] == module
}

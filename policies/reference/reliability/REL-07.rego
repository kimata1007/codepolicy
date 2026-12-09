package codepolicy.reliability.rel07

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

error_results := [fact |
	some fact in input.facts
	fact.kind == "error.handled"
]

violations := [finding |
	some fact in error_results
	fact.certainty == "exact"
	object.get(object.get(fact.attributes, "codepolicy", {}), "handling", "unknown") == "ignored"
	finding := {"message": "error result is discarded without handling or propagation", "subject": fact.subject, "evidence": fact.evidence_ids}
]

unknowns := array.concat(unresolved_certainty, unresolved_handling)

unresolved_certainty := [finding |
	some fact in error_results
	fact.certainty != "exact"
	finding := {"message": "error handling cannot be verified", "reason": "error value use or dispatch resolution is incomplete", "subject": fact.subject, "evidence": fact.evidence_ids}
]

unresolved_handling := [finding |
	some fact in error_results
	fact.certainty == "exact"
	object.get(object.get(fact.attributes, "codepolicy", {}), "handling", "unknown") == "unknown"
	finding := {"message": "error handling cannot be verified", "reason": "error value use or dispatch resolution is incomplete", "subject": fact.subject, "evidence": fact.evidence_ids}
]

package codepolicy.reliability.rel09

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

acquisitions := [fact |
	some fact in input.facts
	fact.kind == "resource.acquire"
]

violations := [finding |
	some fact in acquisitions
	operation := input.nodes[fact.subject]
	attributes := object.get(fact.attributes, "codepolicy", object.get(operation.attributes, "codepolicy", {}))
	fact.certainty == "exact"
	object.get(attributes, "resource_release_guarantee", object.get(attributes, "release_guarantee", "")) != "all_exit_paths"
	has_release_site(fact, attributes)
	finding := {"message": "resource release is not guaranteed on every exit path", "subject": operation.id, "evidence": fact.evidence_ids}
]

unknowns := array.concat(unresolved_ownership, unresolved_analysis)

unresolved_ownership := [finding |
	some fact in acquisitions
	operation := input.nodes[fact.subject]
	attributes := object.get(fact.attributes, "codepolicy", object.get(operation.attributes, "codepolicy", {}))
	object.get(attributes, "resource_release_guarantee", "unknown") == "unknown"
	not has_release_site(fact, attributes)
	finding := {"message": "resource ownership or release cannot be verified", "reason": "the resource handle or its release path is unresolved", "subject": operation.id, "evidence": fact.evidence_ids}
]

unresolved_analysis := [finding |
	some fact in acquisitions
	fact.certainty != "exact"
	operation := input.nodes[fact.subject]
	finding := {"message": "resource acquisition cannot be analyzed exactly", "reason": "the resource acquisition resolution is incomplete", "subject": operation.id, "evidence": fact.evidence_ids}
]

has_release_site(fact, _) if {
	some related in fact.related
	release := input.nodes[related]
	object.get(object.get(release.attributes, "codepolicy", {}), "operation", "") == "resource.release"
}

has_release_site(_, attributes) if object.get(attributes, "resource_release_observed", false) == true

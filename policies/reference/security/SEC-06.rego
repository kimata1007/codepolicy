package codepolicy.security.sec06

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

violations := [finding |
	some fact in input.facts
	fact.kind == "security.tls_certificate_verification"
	attributes := object.get(fact.attributes, "codepolicy", {})
	object.get(attributes, "enabled", false) == true
	object.get(attributes, "resolution", "") == "exact"
	finding := {"message": "TLS certificate verification is disabled", "subject": fact.subject, "evidence": fact.evidence_ids}
]

unknowns := [finding |
	some fact in input.facts
	fact.kind == "security.tls_certificate_verification"
	attributes := object.get(fact.attributes, "codepolicy", {})
	object.get(attributes, "resolution", "") != "exact"
	finding := {"message": "TLS certificate verification setting cannot be determined", "subject": fact.subject, "reason": "the InsecureSkipVerify value is not a constant", "evidence": fact.evidence_ids}
]

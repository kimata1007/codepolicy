package codepolicy.observability.obs01

import rego.v1

result := {"violations": violations, "unknowns": unknowns}

reads := {"database.read", "file.read", "cache.read"}
success_pairs := { ["error_nil", "branch.true"], ["error_non_nil", "branch.false"] }
typescript_audit_call_pairs := {sprintf("%s::%s", [call.from, target.name]) |
	some call in input.edges
	call.kind == "calls"
	target := input.nodes[call.to]
	call.from != ""
}

violations := array.concat(go_missing_audit, array.concat(go_unguarded_audit, array.concat(ts_missing_audit, ts_unguarded_audit)))
unknowns := array.concat(array.concat(go_missing_config, array.concat(go_unrecognized_guard, go_missing_block)), array.concat(ts_missing_config, array.concat(ts_unrecognized_guard, ts_missing_block)))

go_reads := [op |
  some id
  op := input.nodes[id]
  op.kind == "operation"
  op.language == "go"
  object.get(object.get(op.attributes, "codepolicy", {}), "operation", "") in reads
  object.get(object.get(op.attributes, "codepolicy", {}), "caller_function", "") != ""
]

go_classified(op) := fn if {
  caller := object.get(object.get(op.attributes, "codepolicy", {}), "caller_function", "")
  fn := input.nodes[caller]
  object.get(object.get(fn.attributes, "codepolicy", {}), "sensitive_data_access", "") == "true"
}

go_missing_audit := [f |
  some op in go_reads
  fn := go_classified(op)
  methods := object.get(object.get(fn.attributes, "codepolicy", {}), "audit_methods", "")
  methods != ""
  not go_audit_call(fn.id, methods)
  f := {"message": "sensitive data is read without a designated audit check", "subject": op.id, "related": [fn.id], "evidence": op.evidence_ids}
]

go_unguarded_audit := [f |
  some op in go_reads
  fn := go_classified(op)
  methods := object.get(object.get(fn.attributes, "codepolicy", {}), "audit_methods", "")
  methods != ""
  go_audit_call(fn.id, methods)
  go_audit_guard(fn.id, methods)
  block_id := object.get(object.get(op.attributes, "codepolicy", {}), "control_flow_block_id", "")
  go_operation_block_exists(block_id)
  not go_audit_success_dominates(fn.id, methods, block_id)
  f := {"message": "sensitive read is reachable without a successful audit check", "subject": op.id, "related": [fn.id], "evidence": op.evidence_ids}
]

go_missing_config := [f |
  some op in go_reads
  fn := go_classified(op)
  object.get(object.get(fn.attributes, "codepolicy", {}), "audit_methods", "") == ""
  f := {"message": "sensitive data audit methods are not configured", "subject": op.id, "related": [fn.id], "reason": "declare audit_methods on the sensitive data access function", "evidence": op.evidence_ids}
]

go_unrecognized_guard := [f |
  some op in go_reads
  fn := go_classified(op)
  methods := object.get(object.get(fn.attributes, "codepolicy", {}), "audit_methods", "")
  methods != ""
  go_audit_call(fn.id, methods)
  not go_audit_guard(fn.id, methods)
  f := {"message": "audit check has no recognized successful error guard", "subject": op.id, "related": [fn.id], "reason": "the Go slice recognizes error-returning checks guarded by error-nil control flow", "evidence": op.evidence_ids}
]

go_missing_block := [f |
	some op in go_reads
	fn := go_classified(op)
	methods := object.get(object.get(fn.attributes, "codepolicy", {}), "audit_methods", "")
	methods != ""
	go_audit_call(fn.id, methods)
	go_audit_guard(fn.id, methods)
	block_id := object.get(object.get(op.attributes, "codepolicy", {}), "control_flow_block_id", "")
	not go_operation_block_exists(block_id)
	f := {"message": "sensitive read control-flow location is unavailable", "subject": op.id, "related": [fn.id], "reason": "the exact control-flow block is required to verify audit dominance", "evidence": op.evidence_ids}
]

go_operation_block_exists(block_id) if {
	block_id != ""
	some node_id
	node := input.nodes[node_id]
	node.kind == "language_specific.go_basic_block"
	node.name == block_id
}

go_audit_call(function_id, methods) if {
  some call in input.edges
  call.kind == "calls"
  call.from == function_id
  object.get(object.get(call.attributes, "go", {}), "resolution", "") == "exact"
  target := input.nodes[call.to]
  target.kind == "method"
  method_allowed(methods, target.name)
}

go_audit_guard(function_id, methods) if {
  some call in input.edges
  call.kind == "calls"
  call.from == function_id
  object.get(object.get(call.attributes, "go", {}), "resolution", "") == "exact"
  target := input.nodes[call.to]
  target.kind == "method"
  method_allowed(methods, target.name)
  call_id := object.get(object.get(call.attributes, "go", {}), "ssa_operation_id", "")
  some def in input.edges
  def.kind == "flows_to"
  def_node := input.nodes[def.from]
  def_node.name == call_id
  object.get(object.get(def.attributes, "go", {}), "data_flow_kind", "") == "value.definition"
  some transform in input.edges
  transform.kind == "flows_to"
  transform.from == def.to
  object.get(object.get(transform.attributes, "go", {}), "data_flow_kind", "") == "value.transform"
  some use in input.edges
  use.kind == "flows_to"
  use.from == transform.to
  object.get(object.get(use.attributes, "go", {}), "data_flow_kind", "") == "value.use"
  block := input.nodes[use.to]
  object.get(object.get(block.attributes, "go", {}), "kind", "") == "ssa.If"
  some branch in input.edges
  branch.kind == "flows_to"
  branch.from == block.id
  object.get(object.get(branch.attributes, "go", {}), "control_flow_condition", "") in {"error_nil", "error_non_nil"}
}

go_audit_success_dominates(function_id, methods, block_id) if {
  some call in input.edges
  call.kind == "calls"
  call.from == function_id
  object.get(object.get(call.attributes, "go", {}), "resolution", "") == "exact"
  target := input.nodes[call.to]
  target.kind == "method"
  method_allowed(methods, target.name)
  call_id := object.get(object.get(call.attributes, "go", {}), "ssa_operation_id", "")
  some def in input.edges
  def.kind == "flows_to"
  def_node := input.nodes[def.from]
  def_node.name == call_id
  object.get(object.get(def.attributes, "go", {}), "data_flow_kind", "") == "value.definition"
  some transform in input.edges
  transform.kind == "flows_to"
  transform.from == def.to
  object.get(object.get(transform.attributes, "go", {}), "data_flow_kind", "") == "value.transform"
  some use in input.edges
  use.kind == "flows_to"
  use.from == transform.to
  object.get(object.get(use.attributes, "go", {}), "data_flow_kind", "") == "value.use"
  block := input.nodes[use.to]
  object.get(object.get(block.attributes, "go", {}), "kind", "") == "ssa.If"
  some branch in input.edges
  branch.kind == "flows_to"
  branch.from == block.id
  some pair in success_pairs
  pair[0] == object.get(object.get(branch.attributes, "go", {}), "control_flow_condition", "")
  pair[1] == object.get(object.get(branch.attributes, "go", {}), "control_flow_kind", "")
  go_successful_branch_reaches(branch.to, block_id)
}

go_successful_branch_reaches(branch_target_id, block_id) if {
	target := input.nodes[branch_target_id]
	target.name == block_id
}

go_successful_branch_reaches(branch_target_id, block_id) if {
	some dominates in input.edges
	dominates.kind == "control_flow_dominates"
	dominates.from == branch_target_id
	target := input.nodes[dominates.to]
	target.name == block_id
}

ts_reads := [op |
  some id
  op := input.nodes[id]
  op.kind == "operation"
  op.language == "typescript"
  object.get(object.get(op.attributes, "codepolicy", {}), "operation", "") in reads
  ts_function(op) != null
]

ts_function(op) := fn if {
  some edge in input.edges
  edge.kind == "contains"
  edge.to == op.id
  fn := input.nodes[edge.from]
  fn.kind == "method"
  object.get(object.get(op.attributes, "typescript", {}), "caller", "") == object.get(object.get(fn.attributes, "typescript", {}), "declaration_id", "")
}

ts_missing_audit := [f |
  some op in ts_reads
  fn := ts_function(op)
  object.get(object.get(fn.attributes, "codepolicy", {}), "sensitive_data_access", "") == "true"
  methods := object.get(object.get(fn.attributes, "codepolicy", {}), "audit_methods", "")
  methods != ""
  not ts_has_audit_call(fn.id, methods)
  f := {"message": "sensitive data is read without a designated audit check", "subject": op.id, "related": [fn.id], "evidence": op.evidence_ids}
]

ts_unguarded_audit := [f |
  some op in ts_reads
  fn := ts_function(op)
  object.get(object.get(fn.attributes, "codepolicy", {}), "sensitive_data_access", "") == "true"
  methods := object.get(object.get(fn.attributes, "codepolicy", {}), "audit_methods", "")
  methods != ""
  ts_has_audit_call(fn.id, methods)
  ts_audit_guard(fn.id, methods)
  ts_operation_block_exists(op)
  not ts_audit_success_dominates(fn.id, methods, op)
  f := {"message": "sensitive read is reachable without a successful audit check", "subject": op.id, "related": [fn.id], "evidence": op.evidence_ids}
]

ts_missing_config := [f |
  some op in ts_reads
  fn := ts_function(op)
  object.get(object.get(fn.attributes, "codepolicy", {}), "sensitive_data_access", "") == "true"
  object.get(object.get(fn.attributes, "codepolicy", {}), "audit_methods", "") == ""
  f := {"message": "sensitive data audit methods are not configured", "subject": op.id, "related": [fn.id], "reason": "declare audit_methods on the sensitive data access function", "evidence": op.evidence_ids}
]

ts_missing_block := [f |
	some op in ts_reads
	fn := ts_function(op)
	object.get(object.get(fn.attributes, "codepolicy", {}), "sensitive_data_access", "") == "true"
	methods := object.get(object.get(fn.attributes, "codepolicy", {}), "audit_methods", "")
	methods != ""
	ts_has_audit_call(fn.id, methods)
	ts_audit_guard(fn.id, methods)
	not ts_operation_block_exists(op)
	f := {"message": "sensitive read control-flow location is unavailable", "subject": op.id, "related": [fn.id], "reason": "the exact control-flow block is required to verify audit dominance", "evidence": op.evidence_ids}
]

ts_unrecognized_guard := [f |
  some op in ts_reads
  fn := ts_function(op)
  object.get(object.get(fn.attributes, "codepolicy", {}), "sensitive_data_access", "") == "true"
  methods := object.get(object.get(fn.attributes, "codepolicy", {}), "audit_methods", "")
  methods != ""
  ts_has_audit_call(fn.id, methods)
  not ts_audit_guard(fn.id, methods)
  f := {"message": "audit check has no recognized successful boolean guard", "subject": op.id, "related": [fn.id], "reason": "the TypeScript slice recognizes a direct boolean check whose successful branch dominates the read", "evidence": op.evidence_ids}
]

ts_audit_guard(function_id, methods) if {
  some call in input.edges
  call.kind == "calls"
  call.from == function_id
  object.get(object.get(call.attributes, "typescript", {}), "resolution", "") == "exact"
  target := input.nodes[call.to]
  target.kind == "method"
  method_allowed(methods, target.name)
  object.get(object.get(call.attributes, "typescript", {}), "guard_resolution", "") == "exact"
  object.get(object.get(call.attributes, "typescript", {}), "guard_success_branch", "") != ""
  object.get(object.get(call.attributes, "typescript", {}), "control_flow_block", "") != ""
}

ts_has_audit_call(function_id, methods) if {
	some candidate in split(methods, ",")
	pair := sprintf("%s::%s", [function_id, trim_space(candidate)])
	pair in typescript_audit_call_pairs
}

ts_audit_success_dominates(function_id, methods, op) if {
  some call in input.edges
  call.kind == "calls"
  call.from == function_id
  object.get(object.get(call.attributes, "typescript", {}), "resolution", "") == "exact"
  target := input.nodes[call.to]
  target.kind == "method"
  method_allowed(methods, target.name)
  object.get(object.get(call.attributes, "typescript", {}), "guard_resolution", "") == "exact"
  call_block_id := object.get(object.get(call.attributes, "typescript", {}), "control_flow_block", "")
  success_branch := object.get(object.get(call.attributes, "typescript", {}), "guard_success_branch", "")
  some branch_id
  branch := input.nodes[branch_id]
  object.get(object.get(branch.attributes, "typescript", {}), "block_id", "") == call_block_id
  object.get(object.get(branch.attributes, "typescript", {}), "control_flow_kind", "") == "branch"
  some success_edge in input.edges
  success_edge.kind == "flows_to"
  success_edge.from == branch.id
  object.get(object.get(success_edge.attributes, "typescript", {}), "control_flow_condition", "") == success_branch
  read_block_id := object.get(object.get(op.attributes, "codepolicy", {}), "control_flow_block", "")
  some read_block_node
  read_block := input.nodes[read_block_node]
  object.get(object.get(read_block.attributes, "typescript", {}), "block_id", "") == read_block_id
  ts_block_dominates(success_edge.to, read_block.id)
}

ts_operation_block_exists(op) if {
	block_id := object.get(object.get(op.attributes, "codepolicy", {}), "control_flow_block", "")
	block_id != ""
	some node_id
	node := input.nodes[node_id]
	node.kind == "operation"
	object.get(object.get(node.attributes, "typescript", {}), "block_id", "") == block_id
}

ts_block_dominates(block_id, block_id)

ts_block_dominates(from, to) if {
  some dominance in input.edges
  dominance.kind == "control_flow_dominates"
  dominance.from == from
  dominance.to == to
}

method_allowed(methods, name) if {
	methods == name
}

approved_method(methods, name) if {
  names := split(methods, ",")
  names[_] == name
}

method_allowed(methods, name) if {
	some candidate in split(methods, ",")
	trim_space(candidate) == name
}

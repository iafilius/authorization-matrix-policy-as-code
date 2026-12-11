package iam.matrix.guardrails

import rego.v1

interactive_levels := {"ssh_standard", "ssh_sudo", "rdp_admin"}

privileged_levels := {"ssh_sudo", "rdp_admin", "prod_deploy", "audit_log_admin"}

sod_conflicts := {["prod_deploy", "audit_log_admin"]}

max_npas := 10

max_resources := 10

max_tier0_session_hours := 4

target_matrix := input.after if {
	input.after
} else := input

# 1. Hard Guardrail: Service accounts must never receive interactive shell/RDP access
deny contains msg if {
	some entry in target_matrix.entries
	entry.principal_type == "service_account"
	entry.access_level in interactive_levels
	msg := sprintf("Entry %s: service account '%s' cannot have interactive access '%s'", [
		entry.id,
		entry.principal,
		entry.access_level,
	])
}

# 2a. Hard Guardrail: Tier-0 resources require PAM/JIT groups
deny contains msg if {
	some entry in target_matrix.entries
	entry.target_tier == "tier-0"
	entry.principal_type != "pam_jit_group"
	msg := sprintf("Entry %s: Tier-0 target '%s' requires a pam_jit_group (got '%s')", [
		entry.id,
		entry.target_resource,
		entry.principal_type,
	])
}

# 2b. Hard Guardrail: Tier-0 PAM/JIT sessions must be > 0 and <= 4 hours
deny contains msg if {
	some entry in target_matrix.entries
	entry.target_tier == "tier-0"
	entry.principal_type == "pam_jit_group"
	hours := object.get(entry, "max_session_hours", 0)
	invalid_tier0_session(hours)
	msg := sprintf("Entry %s: Tier-0 PAM/JIT session duration must be between 1 and %d hours (got %v)", [
		entry.id,
		max_tier0_session_hours,
		hours,
	])
}

invalid_tier0_session(hours) if {
	hours <= 0
}

invalid_tier0_session(hours) if {
	hours > max_tier0_session_hours
}

# 3. Hard Guardrail: No wildcard targets in production tiers
deny contains msg if {
	some entry in target_matrix.entries
	entry.target_tier in {"tier-0", "tier-1"}
	contains(entry.target_resource, "*")
	msg := sprintf("Entry %s: wildcard target '%s' is forbidden in %s", [
		entry.id,
		entry.target_resource,
		entry.target_tier,
	])
}

# 4a. Hard Guardrail: Mandatory business_owner
deny contains msg if {
	some entry in target_matrix.entries
	trim_space(object.get(entry, "business_owner", "")) == ""
	msg := sprintf("Entry %s: missing required governance metadata 'business_owner'", [entry.id])
}

# 4b. Hard Guardrail: Mandatory review_date
deny contains msg if {
	some entry in target_matrix.entries
	trim_space(object.get(entry, "review_date", "")) == ""
	msg := sprintf("Entry %s: missing required governance metadata 'review_date'", [entry.id])
}

# 5. Hard Guardrail: Segregation of Duties (direct and transitive via nested groups)
all_principals contains p if {
	some entry in target_matrix.entries
	p := entry.principal
}

all_principals contains p if {
	memberships := object.get(target_matrix, "group_memberships", {})
	some p, _ in memberships
}

membership_graph[p] := object.get(memberships, p, []) if {
	memberships := object.get(target_matrix, "group_memberships", {})
	some p in all_principals
}

effective_access_levels(principal) := levels if {
	reachable := graph.reachable(membership_graph, {principal})
	levels := {entry.access_level |
		some entry in target_matrix.entries
		entry.principal in reachable
	}
}

deny contains msg if {
	some principal in all_principals
	levels := effective_access_levels(principal)
	some pair in sod_conflicts
	pair[0] in levels
	pair[1] in levels
	msg := sprintf("SoD violation: principal '%s' holds conflicting access levels '%s' and '%s' (direct or transitive)", [
		principal,
		pair[0],
		pair[1],
	])
}

# 6a. CIA Guardrail: High Confidentiality forbids standard human accounts
deny contains msg if {
	cia := object.get(target_matrix, "cia_rating", {})
	object.get(cia, "confidentiality", "low") == "high"
	some entry in target_matrix.entries
	entry.principal_type == "human_standard"
	msg := sprintf("Entry %s: High Confidentiality requires pam_jit_group instead of human_standard ('%s')", [
		entry.id,
		entry.principal,
	])
}

# 6b. CIA Guardrail: High Confidentiality caps PAM/JIT sessions at 4 hours
deny contains msg if {
	cia := object.get(target_matrix, "cia_rating", {})
	object.get(cia, "confidentiality", "low") == "high"
	some entry in target_matrix.entries
	entry.principal_type == "pam_jit_group"
	entry.target_tier != "tier-0"
	hours := object.get(entry, "max_session_hours", 0)
	invalid_tier0_session(hours)
	msg := sprintf("Entry %s: High Confidentiality requires PAM/JIT session duration between 1 and %d hours (got %v)", [
		entry.id,
		max_tier0_session_hours,
		hours,
	])
}

# 6c. CIA Guardrail: High Availability forbids non-PAM privileged admin access
deny contains msg if {
	cia := object.get(target_matrix, "cia_rating", {})
	object.get(cia, "availability", "low") == "high"
	some entry in target_matrix.entries
	entry.access_level in {"ssh_sudo", "rdp_admin"}
	entry.principal_type != "pam_jit_group"
	msg := sprintf("Entry %s: High Availability requires pam_jit_group for privileged access '%s' (got '%s')", [
		entry.id,
		entry.access_level,
		entry.principal_type,
	])
}

# 7a. Content Heuristic (WARN): > 10 distinct NPAs in one matrix
warn contains msg if {
	npas := {entry.principal |
		some entry in target_matrix.entries
		entry.principal_type == "service_account"
	}
	count(npas) > max_npas
	msg := sprintf("Heuristic warning: matrix references %d distinct NPAs (threshold: %d); review scope", [
		count(npas),
		max_npas,
	])
}

# 7b. Content Heuristic (WARN): > 10 distinct target resources in one matrix
warn contains msg if {
	resources := {entry.target_resource | some entry in target_matrix.entries}
	count(resources) > max_resources
	msg := sprintf("Heuristic warning: matrix references %d distinct target resources (threshold: %d); consider splitting", [
		count(resources),
		max_resources,
	])
}

# 7c. Content Heuristic (WARN): Cross-environment principal (both non-prod and prod)
warn contains msg if {
	some a in target_matrix.entries
	some b in target_matrix.entries
	a.principal == b.principal
	a.target_tier == "non-prod"
	b.target_tier in {"tier-0", "tier-1"}
	msg := sprintf("Heuristic warning: principal '%s' spans both non-prod and production (%s); lateral-movement risk", [
		a.principal,
		b.target_tier,
	])
}

# 7d. Content Heuristic (WARN): Generic/shared account naming pattern
warn contains msg if {
	some entry in target_matrix.entries
	lower_name := lower(entry.principal)
	generic_prefix(lower_name)
	msg := sprintf("Entry %s: principal '%s' matches a generic/shared naming pattern; verify individual accountability", [
		entry.id,
		entry.principal,
	])
}

generic_prefix(name) if {
	startswith(name, "shared-")
}

generic_prefix(name) if {
	startswith(name, "team-")
}

# 7e. Specialist Heuristic (WARN): Cross-tier group jumping (Tier-0 + Tier-1/non-prod)
warn contains msg if {
	some a in target_matrix.entries
	some b in target_matrix.entries
	a.principal == b.principal
	a.target_tier == "tier-0"
	b.target_tier in {"tier-1", "non-prod"}
	msg := sprintf("Heuristic warning: principal '%s' spans Tier-0 and %s (breaks Enterprise Access / Tiering Model)", [
		a.principal,
		b.target_tier,
	])
}

# 7f. Specialist Heuristic (WARN): Deep group nesting (> 3 hops in group_memberships)
warn contains msg if {
	memberships := object.get(target_matrix, "group_memberships", {})
	some g0, parents1 in memberships
	some g1 in parents1
	some g2 in object.get(memberships, g1, [])
	some g3 in object.get(memberships, g2, [])
	some g4 in object.get(memberships, g3, [])
	count({g0, g1, g2, g3, g4}) == 5
	msg := sprintf("Heuristic warning: deep group nesting (>3 hops) from '%s' -> '%s' -> '%s' -> '%s' -> '%s'; hides shadow admins", [
		g0,
		g1,
		g2,
		g3,
		g4,
	])
}

# 7g. Specialist Heuristic (WARN): Overlapping / redundant grants for same (principal, target)
warn contains msg if {
	some a in target_matrix.entries
	some b in target_matrix.entries
	a.principal == b.principal
	a.target_resource == b.target_resource
	a.access_level < b.access_level
	msg := sprintf("Heuristic warning: overlapping grants for '%s' on '%s' ('%s' and '%s'); risk of hidden privilege persistence", [
		a.principal,
		a.target_resource,
		a.access_level,
		b.access_level,
	])
}

# 7h. Specialist Heuristic (WARN): High admin-to-read ratio (> 50% admin when >= 4 entries)
warn contains msg if {
	total := count(target_matrix.entries)
	total >= 4
	admin_entries := [e |
		some e in target_matrix.entries
		e.access_level in {"ssh_sudo", "rdp_admin"}
	]
	count(admin_entries) * 2 > total
	msg := sprintf("Heuristic warning: high admin ratio (%d of %d entries grant ssh_sudo/rdp_admin); verify least privilege", [
		count(admin_entries),
		total,
	])
}

# 7i. Specialist Heuristic (WARN): External / vendor accounts on production or High-CIA
external_prefix(name) if {
	startswith(name, "ext-")
}

external_prefix(name) if {
	startswith(name, "vendor-")
}

external_prefix(name) if {
	startswith(name, "contractor-")
}

external_prefix(name) if {
	startswith(name, "3p-")
}

matrix_is_high_cia if {
	cia := object.get(target_matrix, "cia_rating", {})
	some _, rating in cia
	rating == "high"
}

warn contains msg if {
	some entry in target_matrix.entries
	external_prefix(lower(entry.principal))
	entry.target_tier in {"tier-0", "tier-1"}
	msg := sprintf("Entry %s: external/vendor principal '%s' targets production (%s); require vendor-risk review", [
		entry.id,
		entry.principal,
		entry.target_tier,
	])
}

warn contains msg if {
	matrix_is_high_cia
	some entry in target_matrix.entries
	external_prefix(lower(entry.principal))
	entry.target_tier == "non-prod"
	msg := sprintf("Entry %s: external/vendor principal '%s' on High-CIA matrix; require vendor-risk review", [
		entry.id,
		entry.principal,
	])
}

# 7j. Specialist Heuristic (WARN): Self-certification smell (principal == business_owner on privileged access)
warn contains msg if {
	some entry in target_matrix.entries
	entry.access_level in privileged_levels
	owner := trim_space(object.get(entry, "business_owner", ""))
	owner != ""
	lower(entry.principal) == lower(owner)
	msg := sprintf("Entry %s: self-certification smell — principal '%s' is also listed as its own business_owner", [
		entry.id,
		entry.principal,
	])
}

# 7k. Specialist Heuristic (WARN): Fragmented ownership (> 2 distinct business_owner teams)
warn contains msg if {
	owners := {owner |
		some entry in target_matrix.entries
		owner := trim_space(object.get(entry, "business_owner", ""))
		owner != ""
	}
	count(owners) > 2
	msg := sprintf("Heuristic warning: fragmented ownership — %d distinct business_owner teams in one matrix (threshold: 2)", [
		count(owners),
	])
}

# 7l. Specialist Heuristic (WARN): Fake JIT / standing-privilege creep on non-Tier-0 admin
warn contains msg if {
	some entry in target_matrix.entries
	entry.target_tier != "tier-0"
	entry.access_level in {"ssh_sudo", "rdp_admin"}
	hours := object.get(entry, "max_session_hours", 0)
	fake_jit_session(hours)
	msg := sprintf("Entry %s: standing-privilege creep — privileged '%s' has max_session_hours=%v (expected 1-8h)", [
		entry.id,
		entry.access_level,
		hours,
	])
}

fake_jit_session(hours) if {
	hours <= 0
}

fake_jit_session(hours) if {
	hours > 8
}

# 7m. Specialist Heuristic (WARN): Named individual account instead of RBAC group
rbac_group_prefix(name) if {
	startswith(name, "grp-")
}

rbac_group_prefix(name) if {
	startswith(name, "role-")
}

warn contains msg if {
	some entry in target_matrix.entries
	entry.principal_type == "human_standard"
	lower_name := lower(entry.principal)
	not rbac_group_prefix(lower_name)
	not generic_prefix(lower_name)
	msg := sprintf("Entry %s: named individual account '%s' used instead of an AD/Entra RBAC group (grp-*/role-*)", [
		entry.id,
		entry.principal,
	])
}

# 7n. Specialist Heuristic (WARN): Overly distant review_date (>180d Tier-0/High-CIA, >365d standard)
ns_per_day := 86400000000000

reference_time_ns := time.parse_rfc3339_ns(input.context.evaluated_at) if {
	input.context.evaluated_at
} else := time.now_ns()

max_review_horizon_days(entry) := 180 if {
	entry.target_tier == "tier-0"
} else := 180 if {
	matrix_is_high_cia
} else := 365

warn contains msg if {
	some entry in target_matrix.entries
	date_str := trim_space(object.get(entry, "review_date", ""))
	date_str != ""
	review_ns := time.parse_rfc3339_ns(sprintf("%sT00:00:00Z", [date_str]))
	horizon_days := (review_ns - reference_time_ns) / ns_per_day
	limit := max_review_horizon_days(entry)
	horizon_days > limit
	msg := sprintf("Entry %s: review_date '%s' is %d days out (max horizon: %d days); shorten recertification cycle", [
		entry.id,
		date_str,
		round(horizon_days),
		limit,
	])
}

# 7o. Specialist Heuristic (WARN): Missing change/ticket justification on privileged entries
warn contains msg if {
	some entry in target_matrix.entries
	entry.access_level in privileged_levels
	trim_space(object.get(entry, "justification", "")) == ""
	msg := sprintf("Entry %s: privileged access '%s' is missing a change/ticket 'justification'", [
		entry.id,
		entry.access_level,
	])
}

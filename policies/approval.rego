package iam.matrix.approval

import data.iam.matrix.guardrails
import rego.v1

before_entries := object.get(object.get(input, "before", {}), "entries", [])

after_entries := object.get(object.get(input, "after", {}), "entries", [])

added_or_changed contains entry if {
	some entry in after_entries
	not entry in before_entries
}

removed contains entry if {
	some entry in before_entries
	not entry in after_entries
}

violations := guardrails.deny

cia_rank := {
	"low": 1,
	"medium": 2,
	"high": 3,
}

# Diff-level bypass heuristic: silent CIA downgrade paired with new/modified entries
diff_warnings contains msg if {
	count(added_or_changed) > 0
	before_cia := object.get(object.get(input, "before", {}), "cia_rating", {})
	after_cia := object.get(object.get(input, "after", {}), "cia_rating", {})
	some dim in {"confidentiality", "integrity", "availability"}
	before_val := before_cia[dim]
	after_val := after_cia[dim]
	cia_rank[after_val] < cia_rank[before_val]
	msg := sprintf("Bypass warning: CIA rating '%s' downgraded from '%s' to '%s' in the same change adding/modifying entries", [
		dim,
		before_val,
		after_val,
	])
}

# Diff-level velocity heuristic: bulk privilege spike (>5 privileged additions)
diff_warnings contains msg if {
	added_privileged := [e |
		some e in added_or_changed
		e.access_level in guardrails.privileged_levels
	]
	count(added_privileged) > 5
	msg := sprintf("Velocity warning: bulk privilege spike — single change adds %d privileged entries (threshold: 5)", [
		count(added_privileged),
	])
}

# Diff-level velocity heuristic: bulk matrix expansion (>50% growth on >=4 baseline entries)
diff_warnings contains msg if {
	base_count := count(before_entries)
	base_count >= 4
	added_count := count(added_or_changed)
	added_count * 2 > base_count
	msg := sprintf("Velocity warning: bulk matrix expansion — %d added/modified entries exceeds 50%% of baseline (%d)", [
		added_count,
		base_count,
	])
}

warnings := guardrails.warn | diff_warnings

has_high_cia if {
	cia := object.get(object.get(input, "after", {}), "cia_rating", {})
	some _, rating in cia
	rating == "high"
}

requires_security_review if {
	count(diff_warnings) > 0
}

requires_security_review if {
	some entry in added_or_changed
	entry.target_tier == "tier-0"
}

requires_security_review if {
	some entry in added_or_changed
	entry.access_level in guardrails.privileged_levels
}

requires_security_review if {
	count(added_or_changed) > 0
	has_high_cia
}

required_approvers contains "system_owner" if {
	count(violations) == 0
	count(added_or_changed) > 0
}

required_approvers contains "system_owner" if {
	count(violations) == 0
	count(warnings) > 0
}

required_approvers contains "iam_security" if {
	count(violations) == 0
	requires_security_review
}

default auto_approve := false

auto_approve if {
	count(violations) == 0
	count(warnings) == 0
	count(added_or_changed) == 0
}

status := "blocked" if {
	count(violations) > 0
} else := "auto_approved" if {
	auto_approve
} else := "approval_required"

decision := {
	"status": status,
	"auto_approve": auto_approve,
	"required_approvers": sort([a | some a in required_approvers]),
	"violations": sort([v | some v in violations]),
	"warnings": sort([w | some w in warnings]),
	"summary": {
		"added_or_changed_count": count(added_or_changed),
		"removed_count": count(removed),
		"violation_count": count(violations),
		"warning_count": count(warnings),
	},
}

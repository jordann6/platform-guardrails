package scp

# Service control policy documents, read as JSON (conftest --parser json
# --namespace scp). tf-ci runs this over the files matched by its
# scp_policy_glob input; the hcl2 view the other policies read never sees them,
# because Terraform loads SCP bodies with file() or templatefile().
#
# Only documents with a Statement are evaluated, so a tag policy or a backup
# policy that happens to match the glob is ignored rather than failed.
#
# Allowlist: a caller that genuinely needs an unconditional deny (a Suspended OU
# freeze) lists the statement Sid in a data file in its policy_dir:
#
#   scp_allowlist:
#     unconditional_deny_sids: ["DenyEverythingInSuspendedAccounts"]
#
# The allowlist names a Sid, not a file, so it survives renames and a reviewer
# sees exactly which statement was waved through.

import rego.v1

statements := input.Statement if {
	is_array(input.Statement)
} else := [input.Statement] if {
	is_object(input.Statement)
}

allowlisted_sids := {s | some s in data.scp_allowlist.unconditional_deny_sids}

as_set(v) := {v} if {
	is_string(v)
} else := {x | some x in v} if {
	is_array(v)
} else := set()

sid(st) := object.get(st, "Sid", "(no Sid)")

# SCPs restrict, they never grant. An Allow statement only means something once
# FullAWSAccess is detached (allow-list strategy), and mixing the two strategies
# in one org is how a deny-list org ends up with an account that can do nothing,
# or everything. This gate assumes deny-list.
deny contains msg if {
	some st in statements
	st.Effect != "Deny"

	msg := sprintf(
		"[SCP-1] statement %q has Effect %q. These SCPs are deny-list: every statement must be Deny, with access granted by IAM and FullAWSAccess.",
		[sid(st), st.Effect],
	)
}

# Deny * on * with no Condition is an account freeze. It is correct for exactly
# one place (a Suspended OU), and anywhere else it locks out every principal,
# the break-glass role included, the moment it attaches.
deny contains msg if {
	some st in statements
	st.Effect == "Deny"
	"*" in as_set(object.get(st, "Action", []))
	not st.NotAction
	unconditional_resource(st)
	not st.Condition
	not sid(st) in allowlisted_sids

	msg := sprintf(
		"[SCP-2] statement %q denies Action \"*\" on Resource \"*\" with no Condition, which freezes every principal in every account it attaches to. Scope it with a Condition, or allowlist the Sid under scp_allowlist.unconditional_deny_sids if this is a deliberate freeze.",
		[sid(st)],
	)
}

unconditional_resource(st) if {
	not st.Resource
	not st.NotResource
}

unconditional_resource(st) if {
	"*" in as_set(st.Resource)
}

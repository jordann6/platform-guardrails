package main

# AWS Organizations rules: the structural mistakes an org repo makes that only
# surface at apply time, after the PR has merged.
#
# Every rule here keys off aws_organizations_policy and
# aws_organizations_policy_attachment resources, so a repo that declares none of
# them (every workload repo) produces nothing from this file.
#
# Input is the same hcl2 --combine view the other policies read. Attachments are
# resolved as far as static HCL allows:
#   - policy_id is matched to its aws_organizations_policy by reference, so a
#     TAG_POLICY or DECLARATIVE_POLICY_EC2 attachment never counts as an SCP.
#   - `policy_id = each.value.id` with `for_each = aws_organizations_policy.x`
#     resolves to x.
#   - multiplicity comes from a literal count, a literal toset([...]) / map
#     for_each, or the for_each of the referenced policy. A conditional count
#     (var.enabled ? 1 : 0) is counted as 1, the enabled case.
#   - target_id built from each.* or count.index cannot be attributed to one
#     target and is skipped. Skipping is the safe direction: the rule may miss a
#     breach, it never invents one.

import rego.v1

# AWS quota: at most 5 SCPs attached to one root, OU or account, and the
# AWS-managed FullAWSAccess counts toward it.
scp_limit_per_target := 5

scp_type := "SERVICE_CONTROL_POLICY"

full_aws_access_id := "p-FullAWSAccess"

org_policies[name] := p if {
	some r in resources
	r.type == "aws_organizations_policy"
	name := r.name
	p := {
		"type": object.get(r.body, "type", scp_type),
		"mult": literal_multiplicity(r.body),
		"path": r.path,
	}
}

org_attachments contains r if {
	some r in resources
	r.type == "aws_organizations_policy_attachment"
}

# First aws_organizations_policy.<name> reference in a string.
policy_ref(s) := name if {
	is_string(s)
	m := regex.find_all_string_submatch_n(`aws_organizations_policy\.([A-Za-z0-9_-]+)`, s, 1)
	name := m[0][1]
}

# Every aws_organizations_policy.<name> reference in a string.
policy_refs(s) := {m[1] | some m in regex.find_all_string_submatch_n(`aws_organizations_policy\.([A-Za-z0-9_-]+)`, s, -1)} if {
	is_string(s)
} else := set()

attached_policy(body) := name if {
	name := policy_ref(body.policy_id)
} else := name if {
	contains(body.policy_id, "each.value")
	name := policy_ref(body.for_each)
}

# How many instances a resource block expands to, as a lower bound, from
# literals alone.
literal_multiplicity(body) := body.count if {
	is_number(body.count)
} else := n if {
	is_string(body.for_each)
	m := regex.find_all_string_submatch_n(`^\$\{toset\(\[(.*)\]\)\}$`, body.for_each, 1)
	n := count(regex.find_n(`"[^"]*"`, m[0][1], -1))
} else := count(body.for_each) if {
	is_object(body.for_each)
} else := count(body.for_each) if {
	is_array(body.for_each)
} else := 1

# Attachments also inherit the expansion of a policy they for_each over:
# for_each = aws_organizations_policy.x is one instance per x.
multiplicity(body) := n if {
	regex.match(`^\$\{aws_organizations_policy\.[A-Za-z0-9_-]+\}$`, body.for_each)
	n := org_policies[policy_ref(body.for_each)].mult
} else := literal_multiplicity(body)

attachment_target(body) := t if {
	is_string(body.target_id)
	not contains(body.target_id, "each.")
	not contains(body.target_id, "count.index")
	t := trim_suffix(trim_prefix(body.target_id, "${"), "}")
}

scp_attachments contains a if {
	some r in org_attachments
	name := attached_policy(r.body)
	org_policies[name].type == scp_type
	a := {
		"label": sprintf("%s.%s", [r.type, r.name]),
		"target": attachment_target(r.body),
		"n": multiplicity(r.body),
	}
}

explicit_full_access contains t if {
	some r in org_attachments
	r.body.policy_id == full_aws_access_id
	t := attachment_target(r.body)
}

scp_targets contains a.target if {
	some a in scp_attachments
}

declared_scp_count(t) := sum([a.n | some a in scp_attachments; a.target == t])

implicit_full_access(t) := 0 if {
	t in explicit_full_access
} else := 1

deny contains msg if {
	some t in scp_targets
	declared := declared_scp_count(t)
	total := declared + implicit_full_access(t)
	total > scp_limit_per_target

	msg := sprintf(
		"[ORG-4] target %q would carry %d SCPs (%d declared %v, plus FullAWSAccess), over the AWS limit of %d per root, OU or account. The attach fails at apply time; fold statements into an existing SCP instead.",
		[t, total, declared, sort({a.label | some a in scp_attachments; a.target == t}), scp_limit_per_target],
	)
}

# Names an attachment or a module argument points at.
referenced_policies contains name if {
	some r in org_attachments
	some field in ["policy_id", "for_each"]
	some name in policy_refs(object.get(r.body, field, ""))
}

referenced_policies contains name if {
	some file in input
	some _, mod in file.contents.module
	walk(mod, [_, v])
	some name in policy_refs(v)
}

unattached_scps contains [name, p] if {
	some name, p in org_policies
	p.type == scp_type
	not name in referenced_policies
}

# An SCP nobody attaches is either dead code or, worse, a control the README
# claims is enforced and is not. Warn, because staging a policy one PR ahead of
# its attachment is legitimate.
warn contains msg if {
	some [name, p] in unattached_scps
	msg := sprintf(
		"[ORG-5] %s: aws_organizations_policy.%s is an SCP with no aws_organizations_policy_attachment, so it enforces nothing. Attach it or delete it.",
		[p.path, name],
	)
}

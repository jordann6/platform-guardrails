package scp_test

# Unit tests for policy/scp.rego. Input is one SCP JSON document.

import rego.v1

ids(set) := {substring(m, 1, indexof(m, "]") - 1) | some m in set}

doc(statements) := {"Version": "2012-10-17", "Statement": statements}

test_scoped_deny_passes if {
	count(data.scp.deny) == 0 with input as doc([{"Sid": "A", "Effect": "Deny", "Action": "organizations:LeaveOrganization", "Resource": "*"}])
}

test_single_statement_object_is_read if {
	ids(data.scp.deny) == {"SCP-1"} with input as {"Statement": {"Sid": "A", "Effect": "Allow", "Action": "s3:*", "Resource": "*"}}
}

test_allow_statement_denies if {
	ids(data.scp.deny) == {"SCP-1"} with input as doc([{"Sid": "A", "Effect": "Allow", "Action": "*", "Resource": "*"}])
}

test_unconditional_deny_all_denies if {
	ids(data.scp.deny) == {"SCP-2"} with input as doc([{"Sid": "Freeze", "Effect": "Deny", "Action": ["*"], "Resource": "*"}])
}

test_missing_resource_is_unconditional if {
	ids(data.scp.deny) == {"SCP-2"} with input as doc([{"Sid": "Freeze", "Effect": "Deny", "Action": "*"}])
}

test_conditional_deny_all_passes if {
	count(data.scp.deny) == 0 with input as doc([{
		"Sid": "DenyRootUser", "Effect": "Deny", "Action": "*", "Resource": "*",
		"Condition": {"StringLike": {"aws:PrincipalArn": "arn:aws:iam::*:root"}},
	}])
}

test_not_action_passes if {
	count(data.scp.deny) == 0 with input as doc([{"Sid": "Region", "Effect": "Deny", "NotAction": ["iam:*"], "Resource": "*"}])
}

test_allowlisted_sid_passes if {
	count(data.scp.deny) == 0 with input as doc([{"Sid": "Freeze", "Effect": "Deny", "Action": "*", "Resource": "*"}])
		with data.scp_allowlist.unconditional_deny_sids as ["Freeze"]
}

test_allowlist_is_per_sid if {
	ids(data.scp.deny) == {"SCP-2"} with input as doc([{"Sid": "Other", "Effect": "Deny", "Action": "*", "Resource": "*"}])
		with data.scp_allowlist.unconditional_deny_sids as ["Freeze"]
}

test_tag_policy_is_ignored if {
	count(data.scp.deny) == 0 with input as {"tags": {"CostCenter": {"tag_key": {"@@assign": "CostCenter"}}}}
}

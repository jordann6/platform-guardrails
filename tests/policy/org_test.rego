package org_test

# Unit tests for policy/org.rego. Input mirrors conftest's hcl2 --combine view:
# a list of {path, contents}. Run with `make policy-test` (conftest verify).

import rego.v1

file(contents) := [{"path": "main.tf", "contents": contents}]

scp(name) := {name: [{"name": name, "content": "{}"}]}

root := "${aws_organizations_organization.org.roots[0].id}"

attach(policy) := [{"policy_id": sprintf("${aws_organizations_policy.%s.id}", [policy]), "target_id": root}]

ids(set) := {substring(m, 1, indexof(m, "]") - 1) | some m in set}

# Four declared SCPs plus FullAWSAccess is exactly the limit.
at_limit := file({"resource": {
	"aws_organizations_policy": object.union_n([scp("a"), scp("b"), scp("c"), scp("d")]),
	"aws_organizations_policy_attachment": {"a": attach("a"), "b": attach("b"), "c": attach("c"), "d": attach("d")},
}})

test_at_limit_passes if {
	count(data.main.deny) == 0 with input as at_limit
}

test_fifth_declared_scp_denies if {
	inp := file({"resource": {
		"aws_organizations_policy": object.union_n([scp("a"), scp("b"), scp("c"), scp("d"), scp("e")]),
		"aws_organizations_policy_attachment": {"a": attach("a"), "b": attach("b"), "c": attach("c"), "d": attach("d"), "e": attach("e")},
	}})
	ids(data.main.deny) == {"ORG-4"} with input as inp
}

# Tag and declarative policies have their own quotas and must not count.
test_non_scp_types_do_not_count if {
	inp := file({"resource": {
		"aws_organizations_policy": object.union_n([
			scp("a"), scp("b"), scp("c"), scp("d"),
			{"tags": [{"name": "t", "type": "TAG_POLICY", "content": "{}"}]},
			{"ec2": [{"name": "e", "type": "DECLARATIVE_POLICY_EC2", "content": "{}"}]},
		]),
		"aws_organizations_policy_attachment": {
			"a": attach("a"), "b": attach("b"), "c": attach("c"), "d": attach("d"),
			"t": attach("tags"), "e": attach("ec2"),
		},
	}})
	count(data.main.deny) == 0 with input as inp
}

# for_each over a policy that itself expands from toset() counts every instance.
test_for_each_over_policy_counts_each_instance if {
	inp := file({"resource": {
		"aws_organizations_policy": object.union_n([
			scp("a"), scp("b"), scp("c"),
			{"pair": [{"for_each": "${toset([\"x\", \"y\"])}", "name": "${each.value}", "content": "{}"}]},
		]),
		"aws_organizations_policy_attachment": {
			"a": attach("a"), "b": attach("b"), "c": attach("c"),
			"pair": [{"for_each": "${aws_organizations_policy.pair}", "policy_id": "${each.value.id}", "target_id": root}],
		},
	}})
	ids(data.main.deny) == {"ORG-4"} with input as inp
}

# An explicitly declared FullAWSAccess attachment replaces the implicit one.
test_explicit_full_access_not_double_counted if {
	inp := file({"resource": {
		"aws_organizations_policy": object.union_n([scp("a"), scp("b"), scp("c"), scp("d")]),
		"aws_organizations_policy_attachment": {
			"a": attach("a"), "b": attach("b"), "c": attach("c"), "d": attach("d"),
			"full": [{"policy_id": "p-FullAWSAccess", "target_id": root}],
		},
	}})
	count(data.main.deny) == 0 with input as inp
}

# A target built from each.* cannot be attributed, so it is skipped, not guessed.
test_unresolvable_target_is_skipped if {
	inp := file({"resource": {
		"aws_organizations_policy": object.union_n([scp("a"), scp("b"), scp("c"), scp("d"), scp("e")]),
		"aws_organizations_policy_attachment": {
			"a": attach("a"), "b": attach("b"), "c": attach("c"), "d": attach("d"),
			"e": [{"for_each": "${local.targets}", "policy_id": "${aws_organizations_policy.e.id}", "target_id": "${each.value}"}],
		},
	}})
	count(data.main.deny) == 0 with input as inp
}

test_unattached_scp_warns if {
	inp := file({"resource": {"aws_organizations_policy": scp("orphan")}})
	ids(data.main.warn) == {"ORG-5"} with input as inp
}

test_module_reference_counts_as_attached if {
	inp := file({
		"resource": {"aws_organizations_policy": scp("shared")},
		"module": {"attach": [{"source": "./attach", "policy_ids": ["${aws_organizations_policy.shared.id}"]}]},
	})
	count(data.main.warn) == 0 with input as inp
}

test_unattached_tag_policy_is_not_org5 if {
	inp := file({"resource": {"aws_organizations_policy": {"t": [{"name": "t", "type": "TAG_POLICY", "content": "{}"}]}}})
	count(data.main.warn) == 0 with input as inp
}

test_workload_repo_is_silent if {
	inp := file({"resource": {"aws_s3_bucket": {"b": [{"bucket": "x", "tags": {"Project": "p", "Environment": "e", "Owner": "o", "ManagedBy": "m", "CostCenter": "cc-1234"}}]}}})
	count({m | some m in data.main.deny; startswith(m, "[ORG")}) == 0 with input as inp
	count({m | some m in data.main.warn; startswith(m, "[ORG")}) == 0 with input as inp
}

package network_test

# Unit tests for the NET-5 lab decoy exception in policy/network.rego.

import rego.v1

file(contents) := [{"path": "main.tf", "contents": contents}]

key(user) := {"aws_iam_access_key": {"k": {"user": user}}}

user_with(tags) := {"aws_iam_user": {"u": {"name": "decoy", "tags": tags}}}

ids(set) := {substring(m, 1, indexof(m, "]") - 1) | some m in set}

test_untagged_user_key_still_denied if {
	inp := file({"resource": object.union(key("${aws_iam_user.u.name}"), user_with({"Name": "x"}))})
	"NET-5" in ids(data.main.deny) with input as inp
}

test_lab_tagged_user_key_is_exempt if {
	inp := file({"resource": object.union(key("${aws_iam_user.u.name}"), user_with({"lz-lab": "true"}))})
	not "NET-5" in ids(data.main.deny) with input as inp
}

test_lab_tag_false_is_not_exempt if {
	inp := file({"resource": object.union(key("${aws_iam_user.u.name}"), user_with({"lz-lab": "false"}))})
	"NET-5" in ids(data.main.deny) with input as inp
}

test_key_for_other_user_is_not_exempt if {
	inp := file({"resource": object.union(key("${aws_iam_user.other.name}"), user_with({"lz-lab": "true"}))})
	"NET-5" in ids(data.main.deny) with input as inp
}

test_key_with_no_user_resource_denied if {
	inp := file({"resource": key("someone")})
	"NET-5" in ids(data.main.deny) with input as inp
}

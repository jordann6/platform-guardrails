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

sg(tags) := {"aws_security_group": {"s": {"name": "open", "tags": tags, "ingress": {"from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]}}}}

test_open_sg_without_lab_tag_denied if {
	inp := file({"resource": sg({"Name": "x"})})
	"NET-1" in ids(data.main.deny) with input as inp
}

test_open_sg_tagged_lab_is_exempt if {
	inp := file({"resource": sg({"lz-lab": "true"})})
	not "NET-1" in ids(data.main.deny) with input as inp
}

test_open_sg_lab_tag_false_denied if {
	inp := file({"resource": sg({"lz-lab": "false"})})
	"NET-1" in ids(data.main.deny) with input as inp
}

test_sg_with_no_tags_denied if {
	inp := file({"resource": {"aws_security_group": {"s": {"name": "open", "ingress": {"from_port": 22, "cidr_blocks": ["0.0.0.0/0"]}}}}})
	"NET-1" in ids(data.main.deny) with input as inp
}

package network_test

# Unit tests for policy/network.rego: the lab exceptions and the Azure rules.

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

# --- Azure ---------------------------------------------------------------------------

azure_ids(type, body) := found & azure_rule_ids if {
	found := ids(data.main.deny) with input as file({"resource": {type: {"x": body}}})
}

azure_warn_ids(type, body) := found & azure_rule_ids if {
	found := ids(data.main.warn) with input as file({"resource": {type: {"x": body}}})
}

# Tag rules also fire on these bodies, so only the rules under test are compared.
azure_rule_ids := {"NET-3", "NET-13", "NET-14", "NET-15", "NET-16", "NET-17"}

inbound(fields) := object.union({"name": "r", "direction": "Inbound", "access": "Allow"}, fields)

rule_ids(fields) := azure_ids("azurerm_network_security_rule", inbound(fields))

nsg_ids(rules) := azure_ids("azurerm_network_security_group", {"security_rule": rules})

open_ssh := {"source_address_prefix": "*", "destination_port_range": "22"}

test_nsg_rule_open_ssh if rule_ids(open_ssh) == {"NET-3"}

test_nsg_rule_source_case if {
	every s in ["internet", "INTERNET", "Any", "0.0.0.0/0", "::/0"] {
		rule_ids({"source_address_prefix": s, "destination_port_range": "22"}) == {"NET-3"}
	}
}

test_nsg_rule_plural_source if {
	rule_ids({"source_address_prefixes": ["10.0.0.0/8", "0.0.0.0/0"], "destination_port_range": "22"}) == {"NET-3"}
}

test_nsg_rule_plural_ports if {
	rule_ids({"source_address_prefix": "*", "destination_port_ranges": ["443", "22"]}) == {"NET-3"}
}

test_nsg_rule_web_ports_ok if {
	rule_ids({"source_address_prefix": "*", "destination_port_ranges": ["80", "443"]}) == set()
}

test_nsg_rule_numeric_web_port_ok if {
	rule_ids({"source_address_prefix": "*", "destination_port_range": 443}) == set()
}

test_nsg_rule_range_from_80_denied if {
	rule_ids({"source_address_prefix": "*", "destination_port_range": "80-443"}) == {"NET-3"}
}

test_nsg_rule_missing_port_denied if rule_ids({"source_address_prefix": "*"}) == {"NET-3"}

test_nsg_rule_private_source_ok if {
	rule_ids({"source_address_prefix": "10.0.0.0/8", "destination_port_range": "22"}) == set()
}

test_nsg_rule_unresolved_source_skipped if {
	rule_ids({"source_address_prefix": "${var.source}", "destination_port_range": "22"}) == set()
	rule_ids({"source_address_prefixes": "${var.sources}", "destination_port_range": "22"}) == set()
}

test_nsg_rule_unresolved_port_denied if {
	rule_ids({"source_address_prefix": "*", "destination_port_range": "${var.port}"}) == {"NET-3"}
	rule_ids({"source_address_prefix": "*", "destination_port_ranges": "${var.ports}"}) == {"NET-3"}
}

test_nsg_rule_deny_or_outbound_ok if {
	azure_ids("azurerm_network_security_rule", object.union(inbound(open_ssh), {"access": "Deny"})) == set()
	azure_ids("azurerm_network_security_rule", object.union(inbound(open_ssh), {"direction": "Outbound"})) == set()
}

test_inline_single_rule if nsg_ids(inbound(open_ssh)) == {"NET-13"}

test_inline_second_rule if {
	safe := inbound({"source_address_prefix": "10.0.0.0/8", "destination_port_range": "22"})
	nsg_ids([safe, inbound(open_ssh)]) == {"NET-13"}
	nsg_ids([safe]) == set()
}

test_inline_unnamed_rule_still_denied if nsg_ids(object.remove(inbound(open_ssh), ["name"])) == {"NET-13"}

test_nsg_without_rules_ok if azure_ids("azurerm_network_security_group", {}) == set()

storage_ids(fields) := azure_ids("azurerm_storage_account", object.union({"allow_nested_items_to_be_public": false}, fields))

test_storage_private_ok if storage_ids({}) == set()

test_storage_public_blobs if {
	every v in [true, "true", null] {
		storage_ids({"allow_nested_items_to_be_public": v}) == {"NET-14"}
	}
}

test_storage_public_blobs_omitted if azure_ids("azurerm_storage_account", {}) == {"NET-14"}

test_storage_unresolved_skipped if {
	storage_ids({"allow_nested_items_to_be_public": "${var.x}", "min_tls_version": "${var.tls}"}) == set()
}

test_storage_old_tls if {
	storage_ids({"min_tls_version": "TLS1_0"}) == {"NET-15"}
	storage_ids({"min_tls_version": "TLS1_1"}) == {"NET-15"}
}

test_storage_new_tls_ok if {
	storage_ids({"min_tls_version": "TLS1_2"}) == set()
	storage_ids({"min_tls_version": "TLS1_3"}) == set()
}

test_vault_purge_protection if {
	azure_ids("azurerm_key_vault", {}) == {"NET-16"}
	azure_ids("azurerm_key_vault", {"purge_protection_enabled": false}) == {"NET-16"}
	azure_ids("azurerm_key_vault", {"purge_protection_enabled": true}) == set()
	azure_ids("azurerm_key_vault", {"purge_protection_enabled": "${var.x}"}) == set()
}

marker := {"purge-protection": "off-by-design"}

test_vault_purge_off_by_design_exempt if {
	azure_ids("azurerm_key_vault", {"purge_protection_enabled": false, "tags": marker}) == set()
}

test_vault_marker_in_merge_exempt if {
	every t in [
		`${merge(local.tags, { purge-protection = "off-by-design" })}`,
		"${merge(local.tags, {\n    \"purge-protection\" : \"off-by-design\"\n  })}",
	] {
		azure_ids("azurerm_key_vault", {"purge_protection_enabled": false, "tags": t}) == set()
	}
}

test_vault_marker_needs_explicit_false if {
	azure_ids("azurerm_key_vault", {"tags": marker}) == {"NET-16"}
	azure_ids("azurerm_key_vault", {"purge_protection_enabled": null, "tags": marker}) == {"NET-16"}
}

test_vault_other_tags_not_exempt if {
	every t in [
		{"purge-protection": "off"},
		{"lz-lab": "true"},
		"${local.tags}",
		`${merge(local.tags, { purge-protection = "off" })}`,
		`${merge(local.tags, { no-purge-protection = "off-by-design" })}`,
		"${merge(local.tags, {\n    # purge-protection = \"off-by-design\"\n  })}",
		"${merge(local.tags, {\n    // purge-protection = \"off-by-design\"\n  })}",
	] {
		azure_ids("azurerm_key_vault", {"purge_protection_enabled": false, "tags": t}) == {"NET-16"}
	}
}

test_marker_exempts_only_purge_protection if {
	azure_warn_ids("azurerm_key_vault", {"purge_protection_enabled": false, "tags": marker}) == {"NET-17"}
}

test_public_network_access_warns if {
	every t in ["azurerm_storage_account", "azurerm_key_vault"] {
		azure_warn_ids(t, {}) == {"NET-17"}
		azure_warn_ids(t, {"public_network_access_enabled": true}) == {"NET-17"}
		azure_warn_ids(t, {"public_network_access_enabled": false}) == set()
		azure_warn_ids(t, {"public_network_access_enabled": "${var.x}"}) == set()
	}
}

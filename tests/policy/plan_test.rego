package plan_test

# Unit tests for policy/plan.rego. Attribute shapes follow `terraform show -json`.

import rego.v1

rc(type, after, unknown) := {
	"address": sprintf("%s.x", [type]), "mode": "managed", "type": type, "name": "x",
	"change": {"actions": ["create"], "after": after, "after_unknown": unknown},
}

plan(rcs) := {"format_version": "1.2", "configuration": {}, "resource_changes": rcs}

ids(rcs) := ids_of(plan(rcs))

ids_of(inp) := {id | some m in data.plan.deny with input as inp; id := substring(m, 1, indexof(m, "]") - 1)} |
	{id | some m in data.plan.warn with input as inp; id := substring(m, 1, indexof(m, "]") - 1)}

aws_tags := {"Project": "p", "Environment": "e", "Owner": "o", "ManagedBy": "m"}

# --- AWS ingress

sg(rule) := rc("aws_security_group", {"ingress": [rule]}, {})

open_rule(from, to) := {"from_port": from, "to_port": to, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]}

test_sg_open_ssh if ids([sg(open_rule(22, 22))]) == {"PLAN-1"}

test_sg_open_https_ok if ids([sg(open_rule(443, 443))]) == set()

test_sg_range_starting_at_443 if ids([sg(open_rule(443, 65535))]) == {"PLAN-1"}

test_sg_unknown_port_still_denied if ids([sg({"cidr_blocks": ["0.0.0.0/0"]})]) == {"PLAN-1"}

test_sg_ipv6 if ids([sg({"from_port": 22, "to_port": 22, "ipv6_cidr_blocks": ["::/0"]})]) == {"PLAN-1"}

test_sg_private_ok if ids([sg({"from_port": 22, "to_port": 22, "cidr_blocks": ["10.0.0.0/8"]})]) == set()

test_sg_lab_tag_exempt if {
	ids([rc("aws_security_group", {"ingress": [open_rule(22, 22)], "tags_all": {"lz-lab": "true"}}, {})]) == set()
}

test_sg_without_inline_rules_is_quiet if ids([rc("aws_security_group", {}, {"ingress": true})]) == set()

test_sg_configured_but_unknown_warns if {
	inp := object.union(
		plan([rc("aws_security_group", {}, {"ingress": true})]),
		{"configuration": {"root_module": {"resources": [{"type": "aws_security_group", "name": "x", "expressions": {"ingress": {}}}]}}},
	)
	ids_of(inp) == {"PLAN-5"}
}

test_sg_unknown_cidr_warns if {
	ids([rc("aws_security_group", {"ingress": [{"from_port": 22}]}, {"ingress": [{"cidr_blocks": true}]})]) == {"PLAN-5"}
}

test_sg_unknown_peer_group_is_quiet if {
	ids([rc("aws_security_group", {"ingress": [{"from_port": 22}]}, {"ingress": [{"security_groups": [true]}]})]) == set()
}

test_sg_rule_ingress if {
	ids([rc("aws_security_group_rule", object.union(open_rule(22, 22), {"type": "ingress"}), {})]) == {"PLAN-1"}
}

test_sg_rule_egress_ok if {
	ids([rc("aws_security_group_rule", object.union(open_rule(0, 0), {"type": "egress"}), {})]) == set()
}

test_vpc_ingress_rule_all_ports if {
	ids([rc("aws_vpc_security_group_ingress_rule", {"cidr_ipv6": "::/0", "from_port": null, "to_port": null}, {})]) == {"PLAN-1"}
}

test_delete_and_noop_ignored if {
	every action in ["delete", "no-op", "read"] {
		r := object.union(sg(open_rule(22, 22)), {"change": {"actions": [action]}})
		ids([r]) == set()
	}
}

test_replace_and_update_checked if {
	every actions in [["delete", "create"], ["update"]] {
		r := object.union(sg(open_rule(22, 22)), {"change": {"actions": actions}})
		ids([r]) == {"PLAN-1"}
	}
}

# --- GCP ingress

fw(extra) := rc("google_compute_firewall", object.union({"source_ranges": ["0.0.0.0/0"], "allow": [{"protocol": "tcp", "ports": ["22"]}]}, extra), {"direction": true})

test_gcp_open_default_direction if ids([fw({})]) == {"PLAN-1"}

test_gcp_all_ports if ids([fw({"allow": [{"protocol": "all", "ports": []}]})]) == {"PLAN-1"}

test_gcp_web_ok if ids([fw({"allow": [{"protocol": "tcp", "ports": ["443"]}]})]) == set()

test_gcp_egress_ok if ids([fw({"direction": "EGRESS"})]) == set()

test_gcp_policy_rule if {
	ids([rc("google_compute_network_firewall_policy_rule", {"action": "allow", "direction": "INGRESS", "match": [{"src_ip_ranges": ["0.0.0.0/0"]}]}, {})]) == {"PLAN-1"}
}

# --- Azure ingress

az(extra) := object.union({
	"direction": "Inbound", "access": "Allow", "source_address_prefix": "*", "source_address_prefixes": [],
	"destination_port_range": "22", "destination_port_ranges": [],
}, extra)

nsg(rule) := rc("azurerm_network_security_group", {"security_rule": [rule]}, {})

test_azure_inline_open if ids([nsg(az({}))]) == {"PLAN-1"}

test_azure_standalone_open if ids([rc("azurerm_network_security_rule", az({"source_address_prefix": "Internet"}), {})]) == {"PLAN-1"}

test_azure_prefixes_and_port_list if {
	ids([nsg(az({"source_address_prefix": "", "source_address_prefixes": ["0.0.0.0/0"], "destination_port_range": "", "destination_port_ranges": ["443", "3389"]}))]) == {"PLAN-1"}
}

test_azure_deny_outbound_web_private_ok if {
	every extra in [{"access": "Deny"}, {"direction": "Outbound"}, {"destination_port_range": "443"}, {"source_address_prefix": "VirtualNetwork"}] {
		ids([nsg(az(extra))]) == set()
	}
}

# --- credentials

key := rc("aws_iam_access_key", {"user": "u"}, {})

user(tags) := object.union(rc("aws_iam_user", {"name": "u", "tags_all": tags}, {}), {"change": {"actions": ["no-op"]}})

test_keys_denied if {
	ids([key]) == {"PLAN-2"}
	ids([rc("google_service_account_key", {}, {})]) == {"PLAN-2"}
	ids([key, user({"lz-lab": "false"})]) == {"PLAN-2"}
}

test_lab_decoy_key_exempt if ids([key, user({"lz-lab": "true"})]) == set()

# --- tags

# Azure names match in any case, with or without "_" or "-". AWS names must be exact.
snake_tags := {"project": "p", "environment": "e", "owner": "o", "managed_by": "m"}

test_azure_tag_name_styles if {
	ids([rc("azurerm_key_vault", {"tags": snake_tags}, {})]) == set()
	ids([rc("azurerm_key_vault", {"tags": {"PROJECT": "p", "Environment": "e", "owner": "o", "managed-by": "m"}}, {})]) == set()
	ids([rc("azurerm_key_vault", {"tags": object.remove(snake_tags, ["owner"])}, {"tags": {"owner": true}})]) == set()
}

test_azure_missing_tag_still_denied if {
	every k, _ in snake_tags {
		ids([rc("azurerm_key_vault", {"tags": object.remove(snake_tags, [k])}, {})]) == {"PLAN-3"}
	}
	ids([rc("azurerm_key_vault", {"tags": object.union(object.remove(snake_tags, ["owner"]), {"owners": "o"})}, {})]) == {"PLAN-3"}
}

test_aws_snake_tags_denied if ids([rc("aws_sqs_queue", {"tags_all": snake_tags}, {})]) == {"PLAN-3"}

test_aws_tags if {
	ids([rc("aws_sqs_queue", {"tags_all": aws_tags}, {"tags_all": {}})]) == set()
	ids([rc("aws_sqs_queue", {"tags_all": {"Project": "p"}}, {"tags_all": {}})]) == {"PLAN-3"}
	ids([rc("aws_sqs_queue", {"tags_all": null}, {})]) == {"PLAN-3"}
	ids([rc("aws_sqs_queue", {}, {"tags_all": true})]) == {"PLAN-6"}
}

test_tag_key_with_unknown_value_counts if {
	ids([rc("azurerm_key_vault", {"tags": object.remove(aws_tags, ["Owner"])}, {"tags": {"Owner": true}})]) == set()
}

test_asg_tag_blocks if {
	full := [{"key": k, "value": v} | some k, v in aws_tags]
	ids([rc("aws_autoscaling_group", {"tag": full}, {})]) == set()
	ids([rc("aws_autoscaling_group", {"tag": null}, {})]) == {"PLAN-3"}
}

test_gcp_labels if {
	ids([rc("google_pubsub_topic", {"effective_labels": {"project": "p", "owner": "o", "managed-by": "t"}}, {})]) == set()
	ids([rc("google_pubsub_topic", {"effective_labels": {}}, {})]) == {"PLAN-3"}
}

# --- regions

test_azure_location if {
	ids([rc("azurerm_public_ip", {"location": "West Europe", "tags": aws_tags}, {})]) == {"PLAN-4"}
	ids([rc("azurerm_public_ip", {"location": "East US 2", "tags": aws_tags}, {})]) == set()
	ids([rc("azurerm_dns", {"location": "global"}, {})]) == set()
}

test_gcp_region_and_zone if {
	ids([rc("google_compute_subnetwork", {"region": "europe-west1"}, {})]) == {"PLAN-4"}
	ids([rc("google_compute_disk", {"zone": "us-central1-a"}, {})]) == set()
	ids([rc("google_compute_disk", {"zone": "asia-east1-b"}, {})]) == {"PLAN-4"}
	ids([rc("google_kms_key_ring", {"location": "US"}, {})]) == set()
}

provider_plan(region_expr, vars) := object.union(plan([rc("aws_eip", {}, {})]), {
	"variables": vars,
	"configuration": {"provider_config": {"aws": {"name": "aws", "expressions": region_expr}}},
})

test_aws_provider_region if {
	ids_of(provider_plan({"region": {"constant_value": "eu-west-1"}}, {})) == {"PLAN-4"}
	ids_of(provider_plan({"region": {"constant_value": "us-east-2"}}, {})) == set()
	ids_of(provider_plan({"region": {"references": ["var.region"]}}, {"region": {"value": "eu-west-1"}})) == {"PLAN-4"}
	ids_of(provider_plan({"region": {"references": ["var.region"]}}, {"region": {"value": "us-east-2"}})) == set()
	ids_of(provider_plan({"region": {"references": ["local.region"]}}, {})) == {"PLAN-7"}
}

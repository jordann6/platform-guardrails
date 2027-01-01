package plan

# Rules over `terraform show -json` output. The HCL rules in package main read source
# files, so they cannot see a registry module, a dynamic block, or a value that arrives
# through a variable. The plan has all of those resolved.
#
# Own namespace (like scp), so these never run on HCL and the HCL rules never run here.
# Run through scripts/plan-policy.sh, which also fails when no rule was evaluated.
#
# Three limits are deliberate:
#   - Only resources being created or updated are checked, not the whole estate.
#   - A value Terraform cannot know until apply is a warning, never a pass.
#   - Messages carry addresses, ports, tag keys and regions. No other plan value is
#     printed, because a plan can hold secrets.

import rego.v1

changes contains rc if {
	some rc in input.resource_changes
	rc.mode == "managed"
	some action in rc.change.actions
	action in {"create", "update"}
}

after(rc, field) := object.get(rc.change.after, field, null)

unknown(rc, field) := object.get(object.get(rc.change, "after_unknown", {}), field, false)

# True when the value, or anything inside it, is unknown until apply.
has_unknown(v) if {
	walk(v, [_, true])
}

# Inline rule blocks are computed when a resource does not configure them, so a wholly
# unknown value is normal. It only matters when the source sets the attribute.
unknown_and_configured(rc, field) if {
	unknown(rc, field) == true
	walk(input.configuration, [_, node])
	node.type == rc.type
	node.name == rc.name
	node.expressions[field]
}

# --- PLAN-1 / PLAN-5: ingress open to the internet -------------------------------

aws_inline_groups := {"aws_security_group", "aws_default_security_group"}

public_cidr(c) if {
	is_string(c)
	endswith(c, "/0")
}

aws_web_only(from, to) if {
	from == to
	from in data.main.web_ports
}

port_text(from, to) := "all ports" if {
	from in {null, -1}
} else := sprintf("port %v", [from]) if {
	from == to
} else := sprintf("ports %v-%v", [from, to])

# lz-lab = "true" marks the cloud-security-lab's deliberately open group, as in NET-1.
lab_tagged(rc) if {
	after(rc, "tags_all")["lz-lab"] == "true"
}

lab_tagged(rc) if {
	after(rc, "tags")["lz-lab"] == "true"
}

open_ingress contains [rc.address, port_text(from, to)] if {
	some rc in changes
	rc.type in aws_inline_groups
	not lab_tagged(rc)
	some rule in after(rc, "ingress")
	some field in ["cidr_blocks", "ipv6_cidr_blocks"]
	some cidr in object.get(rule, field, [])
	public_cidr(cidr)
	from := object.get(rule, "from_port", "unknown")
	to := object.get(rule, "to_port", "unknown")
	not aws_web_only(from, to)
}

open_ingress contains [rc.address, port_text(from, to)] if {
	some rc in changes
	rc.type == "aws_security_group_rule"
	after(rc, "type") == "ingress"
	some field in ["cidr_blocks", "ipv6_cidr_blocks"]
	some cidr in after(rc, field)
	public_cidr(cidr)
	from := object.get(rc.change.after, "from_port", "unknown")
	to := object.get(rc.change.after, "to_port", "unknown")
	not aws_web_only(from, to)
}

open_ingress contains [rc.address, port_text(from, to)] if {
	some rc in changes
	rc.type == "aws_vpc_security_group_ingress_rule"
	some field in ["cidr_ipv4", "cidr_ipv6"]
	public_cidr(after(rc, field))
	from := object.get(rc.change.after, "from_port", "unknown")
	to := object.get(rc.change.after, "to_port", "unknown")
	not aws_web_only(from, to)
}

# direction is computed when omitted and defaults to INGRESS, so only EGRESS is excluded.
open_ingress contains [rc.address, gcp_port_text(rule)] if {
	some rc in changes
	rc.type == "google_compute_firewall"
	after(rc, "direction") != "EGRESS"
	some cidr in after(rc, "source_ranges")
	public_cidr(cidr)
	some rule in after(rc, "allow")
	not data.main.gcp_web_only(rule)
}

gcp_port_text(rule) := sprintf("ports %s", [concat(", ", rule.ports)]) if {
	count(rule.ports) > 0
} else := "all ports"

open_ingress contains [rc.address, "every network below the attach point"] if {
	some rc in changes
	rc.type in {"google_compute_firewall_policy_rule", "google_compute_network_firewall_policy_rule"}
	after(rc, "action") == "allow"
	after(rc, "direction") == "INGRESS"
	some m in after(rc, "match")
	some cidr in m.src_ip_ranges
	public_cidr(cidr)
}

# Azure rules, standalone and inline in the NSG, share one shape.
azure_rules contains [rc.address, rc.change.after] if {
	some rc in changes
	rc.type == "azurerm_network_security_rule"
}

azure_rules contains [rc.address, rule] if {
	some rc in changes
	rc.type == "azurerm_network_security_group"
	some rule in after(rc, "security_rule")
}

azure_public_source(rule) if {
	some s in azure_values(rule, "source_address_prefix", "source_address_prefixes")
	lower(s) in {"*", "internet", "any"}
}

azure_public_source(rule) if {
	some s in azure_values(rule, "source_address_prefix", "source_address_prefixes")
	public_cidr(s)
}

azure_values(rule, one, many) := {v | some v in [object.get(rule, one, null)]; is_string(v); v != ""} |
	{v | some v in object.get(rule, many, [])}

azure_web_only(ports) if {
	count(ports) > 0
	every p in ports {
		p in {"80", "443"}
	}
}

open_ingress contains [address, sprintf("ports %s", [concat(", ", sort(ports))])] if {
	some [address, rule] in azure_rules
	lower(rule.direction) == "inbound"
	lower(rule.access) == "allow"
	azure_public_source(rule)
	ports := azure_values(rule, "destination_port_range", "destination_port_ranges")
	not azure_web_only(ports)
}

deny contains msg if {
	some [address, ports] in open_ingress
	msg := sprintf("[PLAN-1] %s would allow ingress from the whole internet on %s. Restrict the source or serve only 80/443.", [address, ports])
}

# Where the source of an ingress rule lives, by type: top-level fields, or fields inside
# an inline block.
source_fields := {
	"aws_security_group_rule": ["cidr_blocks", "ipv6_cidr_blocks"],
	"aws_vpc_security_group_ingress_rule": ["cidr_ipv4", "cidr_ipv6"],
	"google_compute_firewall": ["source_ranges"],
	"google_compute_firewall_policy_rule": ["match"],
	"google_compute_network_firewall_policy_rule": ["match"],
	"azurerm_network_security_rule": ["source_address_prefix", "source_address_prefixes"],
}

inline_sources := {
	"aws_security_group": {"block": "ingress", "fields": ["cidr_blocks", "ipv6_cidr_blocks"]},
	"aws_default_security_group": {"block": "ingress", "fields": ["cidr_blocks", "ipv6_cidr_blocks"]},
	"azurerm_network_security_group": {"block": "security_rule", "fields": ["source_address_prefix", "source_address_prefixes"]},
}

not_ingress(rc) if {
	rc.type == "aws_security_group_rule"
	after(rc, "type") == "egress"
}

not_ingress(rc) if {
	some field in ["direction", "access", "action"]
	value := after(rc, field)
	is_string(value)
	lower(value) in {"egress", "outbound", "deny"}
}

unknown_source contains rc.address if {
	some rc in changes
	not not_ingress(rc)
	some field in source_fields[rc.type]
	has_unknown(unknown(rc, field))
}

unknown_source contains rc.address if {
	some rc in changes
	spec := inline_sources[rc.type]
	some rule in unknown(rc, spec.block)
	some field in spec.fields
	has_unknown(object.get(rule, field, false))
}

unknown_source contains rc.address if {
	some rc in changes
	unknown_and_configured(rc, inline_sources[rc.type].block)
}

warn contains msg if {
	some address in unknown_source
	msg := sprintf("[PLAN-5] %s has an ingress source that is unknown until apply, so it could not be checked. Confirm it is not the whole internet.", [address])
}

# --- PLAN-2: long-lived credentials ------------------------------------------------

# The lab's decoy key, exempt only when its user is in the plan and tagged lz-lab. The
# user may be unchanged, so every resource in the plan is searched, not just changes.
lab_decoy_key(rc) if {
	rc.type == "aws_iam_access_key"
	some u in input.resource_changes
	u.type == "aws_iam_user"
	is_string(after(u, "name"))
	after(u, "name") == after(rc, "user")
	lab_tagged(u)
}

deny contains msg if {
	some rc in changes
	rc.type in {"aws_iam_access_key", "google_service_account_key"}
	not lab_decoy_key(rc)
	msg := sprintf("[PLAN-2] %s would create a long-lived credential. Use OIDC, workload identity or an instance role instead.", [rc.address])
}

# --- PLAN-3 / PLAN-6: required tags and labels ---------------------------------------

# tags_all and effective_labels already include the provider defaults.
tag_spec(rc) := {"field": "tags_all", "required": data.main.required_tags} if {
	startswith(rc.type, "aws_")
	rc.type != "aws_autoscaling_group"
	data.main.taggable(rc.type)
}

tag_spec(rc) := {"field": "tags", "required": data.main.required_tags} if {
	startswith(rc.type, "azurerm_")
	data.main.taggable(rc.type)
}

tag_spec(rc) := {"field": "effective_labels", "required": data.main.required_labels} if {
	data.main.labelable(rc.type)
}

keys_of(v) := {k | some k, _ in v} if {
	is_object(v)
} else := set()

deny contains msg if {
	some rc in changes
	spec := tag_spec(rc)
	not unknown(rc, spec.field) == true

	# A key whose value is unknown is still a key that will be set.
	keys := keys_of(after(rc, spec.field)) | keys_of(unknown(rc, spec.field))
	missing := spec.required - data.main.known_tag_keys(rc.type, keys)
	count(missing) > 0
	msg := sprintf("[PLAN-3] %s would be created or updated without required tags or labels %v", [rc.address, sort(missing)])
}

# Auto Scaling groups use tag blocks, and provider default_tags do not reach them.
deny contains msg if {
	some rc in changes
	rc.type == "aws_autoscaling_group"
	not has_unknown(unknown(rc, "tag"))
	found := {t.key | some t in after(rc, "tag")}
	missing := data.main.required_tags - found
	count(missing) > 0
	msg := sprintf("[PLAN-3] %s would be created or updated without required tags or labels %v", [rc.address, sort(missing)])
}

warn contains msg if {
	some rc in changes
	unknown(rc, tag_spec(rc).field) == true
	msg := sprintf("[PLAN-6] %s has tags or labels that are unknown until apply, so the required keys could not be checked.", [rc.address])
}

warn contains msg if {
	some rc in changes
	rc.type == "aws_autoscaling_group"
	has_unknown(unknown(rc, "tag"))
	msg := sprintf("[PLAN-6] %s has tags or labels that are unknown until apply, so the required keys could not be checked.", [rc.address])
}

# --- PLAN-4 / PLAN-7: approved regions ------------------------------------------------

deny contains msg if {
	some rc in changes
	some region in resource_regions(rc)
	not region in data.main.approved_regions
	msg := sprintf("[PLAN-4] %s would be in %q, which is outside the approved regions %v", [rc.address, region, sort(data.main.approved_regions)])
}

# AWS provider 6 and later put a region on each resource.
resource_regions(rc) := {r | some r in [after(rc, "region")]; is_string(r)} if {
	startswith(rc.type, "aws_")
}

resource_regions(rc) := {r |
	loc := after(rc, "location")
	is_string(loc)
	r := replace(lower(loc), " ", "")
	r != "global"
} if {
	startswith(rc.type, "azurerm_")
}

# Zones reduce to their region. Multi-regions such as US do not match and are skipped.
resource_regions(rc) := {r |
	some field in ["region", "zone", "location"]
	v := after(rc, field)
	is_string(v)
	some m in regex.find_all_string_submatch_n(`^([a-z]+-[a-z]+[0-9]+)(-[a-z])?$`, lower(v), 1)
	r := m[1]
} if {
	startswith(rc.type, "google_")
}

aws_in_plan if {
	some rc in changes
	startswith(rc.type, "aws_")
}

aws_providers[key] := p if {
	aws_in_plan
	some key, p in input.configuration.provider_config
	p.name == "aws"
}

# A provider region is readable when it is a literal or a root variable.
provider_region(p) := p.expressions.region.constant_value

provider_region(p) := input.variables[name].value if {
	not p.module_address
	refs := p.expressions.region.references
	count(refs) == 1
	startswith(refs[0], "var.")
	name := substring(refs[0], 4, -1)
}

deny contains msg if {
	some key, p in aws_providers
	region := provider_region(p)
	not region in data.main.approved_regions
	msg := sprintf("[PLAN-4] provider %s uses %q, which is outside the approved regions %v", [key, region, sort(data.main.approved_regions)])
}

warn contains msg if {
	some key, p in aws_providers
	not provider_region(p)
	msg := sprintf("[PLAN-7] provider %s has a region that cannot be read from the plan, so it could not be checked.", [key])
}

package main

# Network and identity rules: the two categories where a generated snippet that
# "works" is indistinguishable from one that is wide open.

import rego.v1

public_cidrs := {"0.0.0.0/0", "::/0"}

# Ports that are defensible on a public-facing listener. Anything else reaching
# the whole internet is a finding.
web_ports := {80, 443}

# Narrow exception: the cloud-security-lab ships one deliberately open security
# group as a threat surface. It passes NET-1 only when the group itself is tagged
# lz-lab = "true". Every other open group still fails.
lab_tagged(r) if {
	some tags in blocks_of(r.body.tags)
	tags["lz-lab"] == "true"
}

deny contains msg if {
	some r in resources
	r.type == "aws_security_group"
	not lab_tagged(r)
	some ing in blocks_of(r.body.ingress)
	some cidr in ing.cidr_blocks
	cidr in public_cidrs
	not ing.from_port in web_ports

	msg := sprintf(
		"[NET-1] %s: %s.%s allows ingress from %s on port %v. Restrict the CIDR or terminate on 80/443 only.",
		[r.path, r.type, r.name, cidr, ing.from_port],
	)
}

deny contains msg if {
	some r in resources
	r.type == "aws_security_group_rule"
	r.body.type == "ingress"
	some cidr in r.body.cidr_blocks
	cidr in public_cidrs
	not r.body.from_port in web_ports

	msg := sprintf(
		"[NET-2] %s: %s.%s allows ingress from %s on port %v. Restrict the CIDR or terminate on 80/443 only.",
		[r.path, r.type, r.name, cidr, r.body.from_port],
	)
}

# --- Azure NSG rules ---------------------------------------------------------------

# Azure compares these without regard to case. "Any" is the portal's name for "*".
azure_public_sources := {"*", "any", "internet", "0.0.0.0/0", "::/0"}

# The singular and plural forms of an argument, as one set of strings. Ports can be
# written as numbers, so everything is formatted. A whole list that is an unresolved
# reference contributes that reference, so it is not mistaken for an absent argument.
azure_values(rule, one, many) := {sprintf("%v", [v]) |
	some v in [object.get(rule, one, null), object.get(rule, many, null)]
	not v in {null, ""}
	not is_array(v)
} |
	{sprintf("%v", [v]) | some v in object.get(rule, many, [])}

# An unresolved source is skipped. An unresolved port is not: the source is already
# known to be the whole internet, and NET-1 and NET-2 treat it the same way.
azure_open_rule(rule) := {"sources": sources, "ports": ports} if {
	lower(rule.direction) == "inbound"
	lower(rule.access) == "allow"
	sources := {s |
		some s in azure_values(rule, "source_address_prefix", "source_address_prefixes")
		lower(s) in azure_public_sources
	}
	count(sources) > 0
	ports := azure_values(rule, "destination_port_range", "destination_port_ranges")
	not azure_web_only(ports)
}

azure_web_only(ports) if {
	count(ports) > 0
	every p in ports {
		p in {"80", "443"}
	}
}

deny contains msg if {
	some r in resources
	r.type == "azurerm_network_security_rule"
	open := azure_open_rule(r.body)

	msg := sprintf(
		"[NET-3] %s: %s.%s allows inbound traffic from %s on port %s. Restrict the source or serve only 80/443.",
		[r.path, r.type, r.name, concat(", ", sort(open.sources)), concat(", ", sort(open.ports))],
	)
}

# The same rule written inline in the group. Rules built by a dynamic block are not
# visible here. PLAN-1 reads those from the plan.
deny contains msg if {
	some r in resources
	r.type == "azurerm_network_security_group"
	some rule in blocks_of(r.body.security_rule)
	open := azure_open_rule(rule)

	msg := sprintf(
		"[NET-13] %s: %s.%s inline rule %q allows inbound traffic from %s on port %s. Restrict the source or serve only 80/443.",
		[
			r.path, r.type, r.name, object.get(rule, "name", "unnamed"),
			concat(", ", sort(open.sources)), concat(", ", sort(open.ports)),
		],
	)
}

# IAM policy documents usually arrive as jsonencode() or a heredoc, so they
# reach the parser as opaque strings. A string match is the honest limit of
# what static analysis can claim here, which is why this warns rather than
# denies: confirm it by reading the policy, not by trusting the scanner.
iam_types := {"aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"}

warn contains msg if {
	some r in resources
	r.type in iam_types
	doc := r.body.policy
	is_string(doc)
	regex.match(`"Action"\s*:\s*(\[\s*)?"\*"`, doc)
	regex.match(`"Resource"\s*:\s*(\[\s*)?"\*"`, doc)

	msg := sprintf(
		"[NET-4] %s: %s.%s appears to grant Action:* on Resource:*. Scope it before merging.",
		[r.path, r.type, r.name],
	)
}

# Long-lived static credentials in Terraform means a secret in state and,
# eventually, a secret in a screenshot. CI should federate with OIDC instead.
# Narrow exception: the cloud-security-lab plants an access key on a decoy user on
# purpose, so the detections have something to catch. The key is exempt only when
# its user is an aws_iam_user declared in the same scan and tagged lz-lab = "true".
# Access keys cannot be tagged, so the tag on the referenced user is the marker.
# Anything else still fails NET-5.
lab_decoy_key(r) if {
	r.type == "aws_iam_access_key"
	some u in resources
	u.type == "aws_iam_user"
	r.body.user == sprintf("${aws_iam_user.%s.name}", [u.name])
	some tags in blocks_of(u.body.tags)
	tags["lz-lab"] == "true"
}

deny contains msg if {
	some r in resources
	r.type == "aws_iam_access_key"
	not lab_decoy_key(r)

	msg := sprintf(
		"[NET-5] %s: %s.%s creates a long-lived IAM access key. Use OIDC federation or an instance/pod role instead.",
		[r.path, r.type, r.name],
	)
}

# --- GCP -------------------------------------------------------------------------

# VPC firewall rule open to the internet on a non-web port. direction defaults
# to INGRESS when omitted, so an absent direction is treated as ingress.
gcp_ingress(body) if {
	not body.direction
}

gcp_ingress(body) if {
	upper(body.direction) == "INGRESS"
}

deny contains msg if {
	some r in resources
	r.type == "google_compute_firewall"
	gcp_ingress(r.body)
	some cidr in r.body.source_ranges
	cidr in public_cidrs
	some a in blocks_of(r.body.allow)
	not gcp_web_only(a)

	msg := sprintf(
		"[NET-6] %s: %s.%s allows ingress from %s on %v. Restrict source_ranges or limit to 80/443.",
		[r.path, r.type, r.name, cidr, object.get(a, "ports", "all ports")],
	)
}

# An allow with no ports list opens every port of the protocol.
gcp_web_only(a) if {
	count(a.ports) > 0
	every p in a.ports {
		p in {"80", "443"}
	}
}

# Hierarchical and network firewall policy rules carry the same risk one level
# up, where one mistake applies to every VPC beneath the attach point.
deny contains msg if {
	some r in resources
	r.type in {"google_compute_firewall_policy_rule", "google_compute_network_firewall_policy_rule"}
	lower(r.body.action) == "allow"
	upper(r.body.direction) == "INGRESS"
	some m in blocks_of(r.body.match)
	some cidr in m.src_ip_ranges
	cidr in public_cidrs

	msg := sprintf(
		"[NET-7] %s: %s.%s allows ingress from %s at the policy level, which every VPC beneath it inherits.",
		[r.path, r.type, r.name, cidr],
	)
}

# Same reasoning as aws_iam_access_key: a service account key is a long-lived
# credential in state. Workload Identity Federation replaces it.
deny contains msg if {
	some r in resources
	r.type == "google_service_account_key"

	msg := sprintf(
		"[NET-8] %s: %s.%s creates a long-lived service account key. Use Workload Identity Federation or impersonation instead.",
		[r.path, r.type, r.name],
	)
}

# access_config on a network interface is what gives a VM an external IP.
deny contains msg if {
	some r in resources
	r.type in {"google_compute_instance", "google_compute_instance_template"}
	some ni in blocks_of(r.body.network_interface)
	ni.access_config

	msg := sprintf(
		"[NET-9] %s: %s.%s attaches an access_config, which gives the VM an external IP. Use IAP for admin access and Cloud NAT for egress.",
		[r.path, r.type, r.name],
	)
}

public_principals := {"allUsers", "allAuthenticatedUsers"}

deny contains msg if {
	some r in resources
	r.type in {"google_storage_bucket_iam_member", "google_storage_bucket_iam_binding"}
	some m in gcp_members(r.body)
	m in public_principals

	msg := sprintf(
		"[NET-10] %s: %s.%s grants %s on a bucket, which makes its objects public.",
		[r.path, r.type, r.name, m],
	)
}

gcp_members(body) := {body.member} if {
	is_string(body.member)
}

gcp_members(body) := {m | some m in body.members} if {
	is_array(body.members)
}

# Cloud SQL with a public IPv4 address. The org policy sql.restrictPublicIp
# blocks this at apply time; catching it here fails the PR instead.
deny contains msg if {
	some r in resources
	r.type == "google_sql_database_instance"
	some st in blocks_of(r.body.settings)
	some ipc in blocks_of(st.ip_configuration)
	ipc.ipv4_enabled == true

	msg := sprintf(
		"[NET-11] %s: %s.%s enables a public IPv4 address. Use private IP (PSA or PSC) only.",
		[r.path, r.type, r.name],
	)
}

# Basic roles are the GCP equivalent of Action:* on Resource:*.
basic_roles := {"roles/owner", "roles/editor"}

warn contains msg if {
	some r in resources
	r.type in {
		"google_project_iam_member", "google_project_iam_binding",
		"google_folder_iam_member", "google_folder_iam_binding",
		"google_organization_iam_member", "google_organization_iam_binding",
	}
	r.body.role in basic_roles

	msg := sprintf(
		"[NET-12] %s: %s.%s grants basic role %s. Use a predefined or custom role scoped to the job.",
		[r.path, r.type, r.name, r.body.role],
	)
}

# --- Azure storage and Key Vault ---------------------------------------------------
#
# An omitted argument takes the azurerm default, which is the same in 3.117.1 and
# 4.81.0: public blobs allowed, TLS 1.2, purge protection off, public network access on.

# The literal value of an argument as lower-case text, or the provider default when the
# argument is omitted or null. Text, because HCL accepts "true" for true. An unresolved
# reference stays as its "${...}" text, which matches no bad value, so no rule fires.
azure_setting(body, field, fallback) := fallback if {
	object.get(body, field, null) == null
}

azure_setting(body, field, _) := lower(sprintf("%v", [v])) if {
	v := object.get(body, field, null)
	v != null
}

deny contains msg if {
	some r in resources
	r.type == "azurerm_storage_account"
	azure_setting(r.body, "allow_nested_items_to_be_public", "true") == "true"

	msg := sprintf(
		"[NET-14] %s: %s.%s lets containers and blobs be made public. Set allow_nested_items_to_be_public = false (the default is true).",
		[r.path, r.type, r.name],
	)
}

deny contains msg if {
	some r in resources
	r.type == "azurerm_storage_account"
	version := azure_setting(r.body, "min_tls_version", "tls1_2")
	version in {"tls1_0", "tls1_1"}

	msg := sprintf(
		"[NET-15] %s: %s.%s accepts %s. Set min_tls_version = \"TLS1_2\".",
		[r.path, r.type, r.name, upper(version)],
	)
}

# Narrow exception: a vault that must be purged and recreated under the same name, such
# as a lab torn down after each session. It passes NET-16 only when it sets
# purge_protection_enabled = false itself and is tagged purge-protection = "off-by-design".
# A vault that leaves the argument out still fails, tagged or not.
purge_off_by_design(r) if {
	azure_setting(r.body, "purge_protection_enabled", "omitted") == "false"
	purge_marker(r.body.tags)
}

purge_marker(tags) if {
	some t in blocks_of(tags)
	t["purge-protection"] == "off-by-design"
}

# merge(local.tags, {...}) reaches the parser as text, so the marker is matched there.
# The text before it on the line cannot hold "#" or "/", so a commented-out marker does
# not count.
purge_marker(tags) if {
	unresolved(tags)
	regex.match(`(?m)^[^#/\n]*[{,\s]"?purge-protection"?\s*[=:]\s*"off-by-design"`, tags)
}

deny contains msg if {
	some r in resources
	r.type == "azurerm_key_vault"
	azure_setting(r.body, "purge_protection_enabled", "false") == "false"
	not purge_off_by_design(r)

	msg := sprintf(
		"[NET-16] %s: %s.%s has no purge protection, so a deleted vault can be purged before its retention ends. Set purge_protection_enabled = true (it cannot be turned off later), or if this is deliberate, set it to false and tag the vault purge-protection = \"off-by-design\".",
		[r.path, r.type, r.name],
	)
}

# A warning, because a public endpoint behind a default-deny firewall is a valid design.
warn contains msg if {
	some r in resources
	r.type in {"azurerm_storage_account", "azurerm_key_vault"}
	azure_setting(r.body, "public_network_access_enabled", "true") == "true"

	msg := sprintf(
		"[NET-17] %s: %s.%s has public network access on. Confirm its firewall denies by default, or set public_network_access_enabled = false and use a private endpoint.",
		[r.path, r.type, r.name],
	)
}

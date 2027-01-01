package main

# Every resource that costs money or holds data must be attributable to a
# project, an environment, and a human. This is the rule that makes a surprise
# bill traceable to the thing that caused it.

import rego.v1

required_tags := {"Project", "Environment", "Owner", "ManagedBy"}

# Deliberately a list of significant resource types rather than "everything
# taggable" — enumerating every AWS resource produces noise, not safety.
taggable_patterns := [
	"^aws_(instance|db_instance|rds_cluster|s3_bucket|dynamodb_table|eks_cluster|ecs_cluster|ecs_service|lambda_function|vpc|subnet|nat_gateway|elasticache_cluster|kms_key|sqs_queue|sns_topic|cloudwatch_log_group|ecr_repository|efs_file_system|lb|autoscaling_group|secretsmanager_secret)$",
	"^azurerm_(resource_group|storage_account|key_vault|kubernetes_cluster|linux_virtual_machine|windows_virtual_machine|container_registry|mssql_server|mssql_database|linux_web_app|windows_web_app|function_app|virtual_network|public_ip|log_analytics_workspace)$",
]

taggable(type) if {
	matches_any(type, taggable_patterns)
}

# Keys supplied by provider-level default_tags apply to every resource that
# provider creates, so they count toward the requirement.
default_tag_keys contains key if {
	some p in providers
	some dt in blocks_of(p.body.default_tags)
	some key, _ in dt.tags
}

resource_tag_keys(r) := keys if {
	is_object(r.body.tags)
	keys := known_tag_keys(r.type, {k | some k, _ in r.body.tags})
} else := set()

# Azure tag names are not case-sensitive, and Azure repos often write them in snake
# case. So on azurerm types a required name also matches with different case, or with "_"
# or "-" in it: managed_by counts as ManagedBy. Everywhere else the name must be exact.
# Returns the keys as written, plus the required name each one stands for.
known_tag_keys(type, keys) := keys | {name |
	startswith(type, "azurerm_")
	some name in required_tags | {allocation_tag}
	some key in keys
	plain_tag_name(key) == plain_tag_name(name)
}

plain_tag_name(key) := lower(replace(replace(key, "_", ""), "-", ""))

uses_modules if {
	some file in input
	file.contents.module
}

# Resources created inside a module are invisible to HCL-level analysis: the
# policy sees the module call, not the twenty resources it expands into. The
# only static guarantee available for a module-based repo is provider-level
# default_tags, so once a repo uses modules those defaults have to be complete
# on their own.
#
# AWS tag keys are compared case-sensitively on purpose. AWS treats "Owner" and
# "owner" as different keys, and mixed casing silently splits cost allocation
# reports into groups that do not add up.
deny contains msg if {
	uses_modules
	not gcp_only
	not azure_only
	missing := required_tags - default_tag_keys
	count(missing) > 0

	msg := sprintf(
		"[TAG-1] this repo declares module blocks, so resources created inside them can only be tagged by provider default_tags, and those are missing %v (found: %v). Add them to the provider default_tags block.",
		[sort(missing), sort(default_tag_keys)],
	)
}

deny contains msg if {
	some r in resources
	taggable(r.type)

	# Cannot prove anything about tags built by merge() or a variable, so those
	# are left to human review rather than reported as a violation.
	tags := object.get(r.body, "tags", null)
	not unresolved(tags)

	missing := required_tags - (resource_tag_keys(r) | default_tag_keys)
	count(missing) > 0

	msg := sprintf(
		"[TAG-2] %s: %s.%s is missing required tags %v",
		[r.path, r.type, r.name, sort(missing)],
	)
}

# --- Azure modules -------------------------------------------------------------
#
# The azurerm provider has no default_tags, so TAG-1 and FIN-1 ask an Azure repo for
# something it cannot declare. Tags reach the inside of an Azure module only when the
# call passes them, so that is what is checked instead. Resources in the repo's own
# modules are also scanned directly by TAG-2 and FIN-2.
#
# A repo is Azure-only when it declares an Azure provider and no AWS or Google one.

azure_only if {
	some p in providers
	p.name in {"azurerm", "azapi"}
	not aws_or_google_provider
}

aws_or_google_provider if {
	some p in providers
	matches_any(p.name, ["^aws", "^google"])
}

# A warning, because a module may hold nothing taggable or name the input differently.
warn contains msg if {
	azure_only
	some file in input
	some name, block in file.contents.module
	some body in blocks_of(block)
	not body.tags

	msg := sprintf(
		"[TAG-6] %s: module.%s is called without tags. The azurerm provider has no default_tags, so resources inside the module are tagged only if the call passes them.",
		[file.path, name],
	)
}

# --- GCP labels ----------------------------------------------------------------
#
# GCP has labels, not tags, and label keys must be lowercase, so the AWS key set
# above cannot apply as written. A GCP repo is held to the same intent with the
# keys GCP allows: project, owner, managed-by. Environment is stamped per project
# by a project factory in most GCP layouts, so it is not required at provider
# level here.
#
# A repo is treated as GCP-only when every provider block it declares is google
# or google-beta. Mixed repos keep the AWS/Azure rules above.

required_labels := {"project", "owner", "managed-by"}

gcp_only if {
	count(providers) > 0
	every p in providers {
		startswith(p.name, "google")
	}
}

# Keys supplied by provider-level default_labels (google provider 5.0+). They
# apply to every labelable resource the provider creates, same as default_tags.
default_label_keys contains key if {
	some p in providers
	startswith(p.name, "google")
	is_object(p.body.default_labels)
	some key, _ in p.body.default_labels
}

# Types whose label attribute is literally `labels`. GKE clusters
# (resource_labels) and Cloud SQL (settings.user_labels) carry labels under
# other names, so they are enforced at the org by custom constraints rather than
# guessed at here.
labelable_patterns := ["^google_(project|compute_instance|storage_bucket|bigquery_dataset|pubsub_topic|kms_crypto_key|secret_manager_secret|artifact_registry_repository)$"]

labelable(type) if {
	matches_any(type, labelable_patterns)
}

resource_label_keys(body) := keys if {
	is_object(body.labels)
	keys := {k | some k, _ in body.labels}
} else := set()

deny contains msg if {
	gcp_only
	uses_modules
	missing := required_labels - default_label_keys
	count(missing) > 0

	msg := sprintf(
		"[TAG-3] this GCP repo declares module blocks, so resources inside them can only be labelled by provider default_labels, and those are missing %v (found: %v). Add them to the google provider default_labels.",
		[sort(missing), sort(default_label_keys)],
	)
}

# Ratchet. A GCP repo opts in to resource-level label enforcement by declaring
# default_labels on its provider. Repos that predate this rule see the same
# findings as warnings, so adding GCP coverage here does not turn every existing
# GCP repo red on its next push; declaring default_labels is the adoption step.
gcp_labels_adopted if {
	count(default_label_keys) > 0
}

gcp_missing_labels contains [r, missing] if {
	some r in resources
	labelable(r.type)

	labels := object.get(r.body, "labels", null)
	not unresolved(labels)

	missing := required_labels - (resource_label_keys(r.body) | default_label_keys)
	count(missing) > 0
}

deny contains msg if {
	gcp_labels_adopted
	some [r, missing] in gcp_missing_labels
	msg := sprintf("[TAG-4] %s: %s.%s is missing required labels %v", [r.path, r.type, r.name, sort(missing)])
}

warn contains msg if {
	not gcp_labels_adopted
	some [r, missing] in gcp_missing_labels
	msg := sprintf("[TAG-5] %s: %s.%s is missing required labels %v (advisory until the repo declares provider default_labels)", [r.path, r.type, r.name, sort(missing)])
}

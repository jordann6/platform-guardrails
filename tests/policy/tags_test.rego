package tags_test

# Unit tests for tag names in policy/tags.rego and policy/finops.rego: flexible on
# azurerm types, exact everywhere else.

import rego.v1

ids(set) := {substring(m, 1, indexof(m, "]") - 1) | some m in set}

found_ids(type, tags) := out if {
	inp := [{"path": "main.tf", "contents": {"resource": {type: {"x": {"tags": tags}}}}}]
	denied := ids(data.main.deny) with input as inp
	warned := ids(data.main.warn) with input as inp
	out := denied | warned
}

exact := {"Project": "p", "Environment": "e", "Owner": "o", "ManagedBy": "m", "CostCenter": "cc-0001"}

snake := {"project": "p", "environment": "e", "owner": "o", "managed_by": "m", "cost_center": "cc-0001"}

test_azure_accepts_each_style if {
	found_ids("azurerm_resource_group", exact) == set()
	found_ids("azurerm_resource_group", snake) == set()
	found_ids("azurerm_resource_group", {"PROJECT": "p", "environment": "e", "Owner": "o", "managed-by": "m", "Cost-Center": "cc-0001"}) == set()
}

test_azure_missing_tag_denied if {
	every k in ["project", "environment", "owner", "managed_by"] {
		found_ids("azurerm_resource_group", object.remove(snake, [k])) == {"TAG-2"}
	}
	found_ids("azurerm_resource_group", object.remove(snake, ["cost_center"])) == {"FIN-2"}
}

test_azure_similar_name_denied if {
	found_ids("azurerm_resource_group", object.union(object.remove(snake, ["owner"]), {"owners": "o"})) == {"TAG-2"}
}

test_azure_cost_center_value_still_checked if {
	found_ids("azurerm_resource_group", object.union(snake, {"cost_center": "TODO"})) == {"FIN-3"}
	found_ids("azurerm_resource_group", object.union(snake, {"cost_center": "platform"})) == {"FIN-5"}
}

test_azure_every_cost_center_spelling_checked if {
	found_ids("azurerm_resource_group", object.union(snake, {"CostCenter": "TODO"})) == {"FIN-3"}
}

test_aws_names_stay_exact if {
	found_ids("aws_sqs_queue", exact) == set()
	found_ids("aws_sqs_queue", snake) == {"TAG-2", "FIN-2"}
	found_ids("aws_sqs_queue", object.union(object.remove(exact, ["Owner"]), {"owner": "o"})) == {"TAG-2"}
}

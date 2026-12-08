# Compliant org fixture: the root carries four declared SCPs plus the
# AWS-managed FullAWSAccess, exactly the 5-per-target limit. The tag policy on
# the same root has its own quota and must not count toward it.

resource "aws_organizations_organization" "org" {
  feature_set          = "ALL"
  enabled_policy_types = ["SERVICE_CONTROL_POLICY", "TAG_POLICY"]
}

resource "aws_organizations_organizational_unit" "workloads" {
  name      = "Workloads"
  parent_id = aws_organizations_organization.org.roots[0].id
}

resource "aws_organizations_policy" "deny_leave_org" {
  name    = "deny-leave-org"
  content = file("${path.module}/policies/deny-leave-org.json")
}

resource "aws_organizations_policy" "deny_root_user" {
  name    = "deny-root-user"
  type    = "SERVICE_CONTROL_POLICY"
  content = file("${path.module}/policies/deny-root-user.json")
}

resource "aws_organizations_policy" "baseline" {
  for_each = toset(["deny-disable-detective", "deny-public-s3"])
  name     = each.value
  type     = "SERVICE_CONTROL_POLICY"
  content  = file("${path.module}/policies/${each.value}.json")
}

resource "aws_organizations_policy" "region_lockdown" {
  name    = "region-lockdown"
  type    = "SERVICE_CONTROL_POLICY"
  content = file("${path.module}/policies/region-lockdown.json")
}

resource "aws_organizations_policy" "tags" {
  name    = "require-allocation-tags"
  type    = "TAG_POLICY"
  content = file("${path.module}/policies/tag-policy.json")
}

resource "aws_organizations_policy_attachment" "root_deny_leave_org" {
  policy_id = aws_organizations_policy.deny_leave_org.id
  target_id = aws_organizations_organization.org.roots[0].id
}

resource "aws_organizations_policy_attachment" "root_deny_root_user" {
  policy_id = aws_organizations_policy.deny_root_user.id
  target_id = aws_organizations_organization.org.roots[0].id
}

resource "aws_organizations_policy_attachment" "root_baseline" {
  for_each  = aws_organizations_policy.baseline
  policy_id = each.value.id
  target_id = aws_organizations_organization.org.roots[0].id
}

resource "aws_organizations_policy_attachment" "root_tags" {
  policy_id = aws_organizations_policy.tags.id
  target_id = aws_organizations_organization.org.roots[0].id
}

resource "aws_organizations_policy_attachment" "workloads_region_lockdown" {
  policy_id = aws_organizations_policy.region_lockdown.id
  target_id = aws_organizations_organizational_unit.workloads.id
}

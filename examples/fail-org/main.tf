# Non-compliant org fixture. Expected rule IDs: ORG-4 (deny) and ORG-5 (warn).
#
# ORG-4: the root carries five declared SCPs (two of them from one for_each)
# plus FullAWSAccess, six in all, over the AWS limit of five. Terraform plans
# this cleanly; the sixth attach fails at apply, after the PR has merged.
# ORG-5: deny_public_s3 is declared and never attached.

resource "aws_organizations_organization" "org" {
  feature_set          = "ALL"
  enabled_policy_types = ["SERVICE_CONTROL_POLICY"]
}

resource "aws_organizations_policy" "deny_leave_org" {
  name    = "deny-leave-org"
  content = file("${path.module}/policies/deny-leave-org.json")
}

resource "aws_organizations_policy" "deny_root_user" {
  name    = "deny-root-user"
  content = file("${path.module}/policies/deny-root-user.json")
}

resource "aws_organizations_policy" "baseline" {
  for_each = toset(["deny-disable-detective", "require-imdsv2"])
  name     = each.value
  content  = file("${path.module}/policies/${each.value}.json")
}

resource "aws_organizations_policy" "region_lockdown" {
  name    = "region-lockdown"
  content = file("${path.module}/policies/region-lockdown.json")
}

resource "aws_organizations_policy" "deny_public_s3" {
  name    = "deny-public-s3"
  content = file("${path.module}/policies/deny-public-s3.json")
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

resource "aws_organizations_policy_attachment" "root_region_lockdown" {
  policy_id = aws_organizations_policy.region_lockdown.id
  target_id = aws_organizations_organization.org.roots[0].id
}

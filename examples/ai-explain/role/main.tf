# The role the explain job assumes: one model, from one repo's pull requests.
# Copy it into the account that pays for Bedrock. It is not applied from this repo.

terraform {
  required_version = ">= 1.5"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.0"
    }
  }
}

variable "github_subject" {
  description = "OIDC subject of the calling repo's pull requests. Read the prefix with: gh api repos/OWNER/REPO/actions/oidc/customization/sub, then add :pull_request"
  type        = string

  validation {
    condition     = endswith(var.github_subject, ":pull_request") && !strcontains(var.github_subject, "*")
    error_message = "Name one repo's pull_request subject, with no wildcard."
  }
}

variable "model" {
  description = "Model ID without the region prefix. Must match bedrock_model_id in the workflow call."
  type        = string
  default     = "anthropic.claude-haiku-4-5-20251001-v1:0"
}

variable "role_name" {
  description = "Role names are unique per account, so give each repo after the first its own."
  type        = string
  default     = "gha-ai-explain"
}

data "aws_caller_identity" "current" {}

data "aws_region" "current" {}

data "aws_iam_openid_connect_provider" "github" {
  url = "https://token.actions.githubusercontent.com"
}

locals {
  profile = "arn:aws:bedrock:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:inference-profile/us.${var.model}"
}

data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [data.aws_iam_openid_connect_provider.github.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = [var.github_subject]
    }
  }
}

data "aws_iam_policy_document" "invoke" {
  statement {
    sid       = "Profile"
    actions   = ["bedrock:InvokeModelWithResponseStream"]
    resources = [local.profile]
  }

  # The profile routes to several US regions. Direct calls that skip it are refused.
  statement {
    sid       = "ModelThroughProfile"
    actions   = ["bedrock:InvokeModelWithResponseStream"]
    resources = ["arn:aws:bedrock:*::foundation-model/${var.model}"]

    condition {
      test     = "StringEquals"
      variable = "bedrock:InferenceProfileArn"
      values   = [local.profile]
    }
  }
}

resource "aws_iam_role" "explain" {
  name                 = var.role_name
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  max_session_duration = 3600

  tags = {
    Project     = "platform-guardrails"
    Environment = "shared"
    Owner       = "jordan"
    ManagedBy   = "terraform"
    CostCenter  = "cc-0001"
  }
}

resource "aws_iam_role_policy" "invoke" {
  name   = "invoke-one-model"
  role   = aws_iam_role.explain.id
  policy = data.aws_iam_policy_document.invoke.json
}

output "role_arn" {
  value = aws_iam_role.explain.arn
}

# The HCL policies find nothing wrong with the network in this root: the open CIDR goes in
# through a module input and comes out of a dynamic block, so no source file shows a
# resource with 0.0.0.0/0 in it. The plan does. scripts/tests/plan-policy.test.sh plans
# this offline with mock credentials and requires PLAN-1.
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "5.100.0"
    }
  }
}

provider "aws" {
  region                      = "us-east-2"
  access_key                  = "mock"
  secret_key                  = "mock"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true

  default_tags {
    tags = {
      Project     = "plan-fixture"
      Environment = "test"
      Owner       = "platform"
      ManagedBy   = "terraform"
      CostCenter  = "cc-1000"
    }
  }
}

variable "admin_cidrs" {
  type    = list(string)
  default = ["0.0.0.0/0"]
}

module "service" {
  source      = "./modules/service"
  admin_cidrs = var.admin_cidrs
}

# Compliant Azure fixture. The policy suite must report nothing against this.
# Kept separate from examples/pass because azurerm has no default_tags, so an
# Azure-only repo is held to tags passed on each resource and module call.

provider "azurerm" {
  features {}
}

locals {
  tags = {
    Project = "guardrails-fixture"
  }
}

module "spoke" {
  source = "./modules/spoke"
  tags   = local.tags
}

resource "azurerm_resource_group" "app" {
  name     = "rg-guardrails-fixture"
  location = "eastus2"

  tags = {
    Project     = "guardrails-fixture"
    Environment = "dev"
    Owner       = "jordan"
    ManagedBy   = "terraform"
    CostCenter  = "cc-0001"
  }
}

resource "azurerm_network_security_rule" "https" {
  name                       = "allow-https"
  priority                   = 100
  direction                  = "Inbound"
  access                     = "Allow"
  protocol                   = "Tcp"
  source_port_range          = "*"
  destination_port_range     = "443"
  source_address_prefix      = "Internet"
  destination_address_prefix = "*"
}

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

# An open source is fine on a Deny rule, and on an Allow rule that serves only 80/443.
resource "azurerm_network_security_group" "inline" {
  name                = "nsg-guardrails-fixture"
  location            = azurerm_resource_group.app.location
  resource_group_name = azurerm_resource_group.app.name

  security_rule {
    name                       = "allow-web"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_ranges    = ["80", "443"]
    source_address_prefix      = "Internet"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "deny-all"
    priority                   = 4096
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }

  tags = {
    Project     = "guardrails-fixture"
    Environment = "dev"
    Owner       = "jordan"
    ManagedBy   = "terraform"
    CostCenter  = "cc-0001"
  }
}

# min_tls_version is left out on purpose: the provider default is TLS1_2.
resource "azurerm_storage_account" "private" {
  name                            = "stguardrailspass"
  resource_group_name             = azurerm_resource_group.app.name
  location                        = azurerm_resource_group.app.location
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  allow_nested_items_to_be_public = false
  public_network_access_enabled   = false

  tags = {
    Project     = "guardrails-fixture"
    Environment = "dev"
    Owner       = "jordan"
    ManagedBy   = "terraform"
    CostCenter  = "cc-0001"
  }
}

resource "azurerm_key_vault" "protected" {
  name                          = "kv-guardrails-pass"
  resource_group_name           = azurerm_resource_group.app.name
  location                      = azurerm_resource_group.app.location
  tenant_id                     = "00000000-0000-0000-0000-000000000000"
  sku_name                      = "standard"
  purge_protection_enabled      = true
  public_network_access_enabled = false

  tags = {
    Project     = "guardrails-fixture"
    Environment = "dev"
    Owner       = "jordan"
    ManagedBy   = "terraform"
    CostCenter  = "cc-0001"
  }
}

# Purge protection off on purpose: set to false explicitly and marked with the tag.
resource "azurerm_key_vault" "recreated" {
  name                          = "kv-guardrails-lab"
  resource_group_name           = azurerm_resource_group.app.name
  location                      = azurerm_resource_group.app.location
  tenant_id                     = "00000000-0000-0000-0000-000000000000"
  sku_name                      = "standard"
  purge_protection_enabled      = false
  public_network_access_enabled = false

  tags = {
    Project          = "guardrails-fixture"
    Environment      = "dev"
    Owner            = "jordan"
    ManagedBy        = "terraform"
    CostCenter       = "cc-0001"
    purge-protection = "off-by-design"
  }
}

# Azure tag names may be snake case. The same tags on an AWS resource would fail.
resource "azurerm_resource_group" "snake_case" {
  name     = "rg-guardrails-snake"
  location = "eastus2"

  tags = {
    project     = "guardrails-fixture"
    environment = "dev"
    owner       = "jordan"
    managed_by  = "terraform"
    cost_center = "cc-0001"
  }
}

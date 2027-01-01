# Non-compliant Azure fixture. Each block exists to trigger a named rule.

provider "azurerm" {
  features {}
}

# TAG-6: no tags passed into the module.
module "spoke" {
  source = "./modules/spoke"
}

# TAG-2 and FIN-2: no tags at all.
resource "azurerm_resource_group" "app" {
  name     = "rg-guardrails-fixture"
  location = "eastus2"
}

# NET-3: SSH open to the internet.
resource "azurerm_network_security_rule" "ssh" {
  name                       = "allow-ssh"
  priority                   = 100
  direction                  = "Inbound"
  access                     = "Allow"
  protocol                   = "Tcp"
  source_port_range          = "*"
  destination_port_range     = "22"
  source_address_prefix      = "*"
  destination_address_prefix = "*"
}

# NET-13: RDP open to the internet in an inline rule, with the plural arguments.
resource "azurerm_network_security_group" "inline" {
  name                = "nsg-guardrails-fixture"
  location            = azurerm_resource_group.app.location
  resource_group_name = azurerm_resource_group.app.name

  security_rule {
    name                       = "allow-rdp"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_ranges    = ["443", "3389"]
    source_address_prefixes    = ["10.0.0.0/8", "0.0.0.0/0"]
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

# NET-14 (public blobs, by omission), NET-15 (old TLS) and NET-17 (public endpoint).
resource "azurerm_storage_account" "open" {
  name                     = "stguardrailsfail"
  resource_group_name      = azurerm_resource_group.app.name
  location                 = azurerm_resource_group.app.location
  account_tier             = "Standard"
  account_replication_type = "LRS"
  min_tls_version          = "TLS1_0"

  tags = {
    Project     = "guardrails-fixture"
    Environment = "dev"
    Owner       = "jordan"
    ManagedBy   = "terraform"
    CostCenter  = "cc-0001"
  }
}

# NET-16: purge protection left off. Public access is off, so NET-17 stays quiet here.
resource "azurerm_key_vault" "unprotected" {
  name                          = "kv-guardrails-fail"
  resource_group_name           = azurerm_resource_group.app.name
  location                      = azurerm_resource_group.app.location
  tenant_id                     = "00000000-0000-0000-0000-000000000000"
  sku_name                      = "standard"
  public_network_access_enabled = false

  tags = {
    Project     = "guardrails-fixture"
    Environment = "dev"
    Owner       = "jordan"
    ManagedBy   = "terraform"
    CostCenter  = "cc-0001"
  }
}

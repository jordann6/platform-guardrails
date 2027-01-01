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

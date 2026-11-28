resource "azurerm_network_security_rule" "azure-nsg-ssh-from-internet" {
  access                 = "Allow"
  direction              = "Inbound"
  destination_port_range = "22"
  source_address_prefix  = "10.0.0.0/8"
}

resource "azurerm_network_security_rule" "azure-nsg-rdp-from-internet" {
  access                 = "Allow"
  direction              = "Inbound"
  destination_port_range = "3389"
  source_address_prefix  = "10.0.0.0/8"
}

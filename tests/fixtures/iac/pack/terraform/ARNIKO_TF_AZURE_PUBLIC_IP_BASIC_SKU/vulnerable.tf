resource "azurerm_public_ip" "azure-public-ip-basic-sku" {
  sku               = "Basic"
  allocation_method = "Dynamic"
}

resource "azurerm_public_ip" "azure-public-ip-basic-sku" {
  sku               = "Standard"
  allocation_method = "Static"
}

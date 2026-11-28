resource "azurerm_application_gateway" "azure-app-gateway-waf" {
  waf_configuration {
    enabled = false
  }
}

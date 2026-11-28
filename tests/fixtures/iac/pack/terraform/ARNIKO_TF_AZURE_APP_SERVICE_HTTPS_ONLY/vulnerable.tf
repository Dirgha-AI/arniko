resource "azurerm_app_service" "azure-app-service-https-only" {
  https_only = false
}

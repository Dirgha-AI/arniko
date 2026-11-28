resource "azurerm_function_app" "azure-function-app-https-only" {
  https_only = false
}

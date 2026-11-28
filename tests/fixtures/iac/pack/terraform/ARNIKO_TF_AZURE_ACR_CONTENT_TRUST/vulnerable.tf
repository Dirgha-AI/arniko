resource "azurerm_container_registry" "azure-acr-content-trust" {
  trust_policy {
    enabled = false
  }
}

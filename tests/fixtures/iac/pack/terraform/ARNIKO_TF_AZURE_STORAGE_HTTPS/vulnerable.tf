resource "azurerm_storage_account" "fixture" {
  name                       = "arnikoassets"
  https_traffic_only_enabled = false
}

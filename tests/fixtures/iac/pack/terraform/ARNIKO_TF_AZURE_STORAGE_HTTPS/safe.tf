resource "azurerm_storage_account" "fixture" {
  name                      = "arnikoassets"
  enable_https_traffic_only = true
}

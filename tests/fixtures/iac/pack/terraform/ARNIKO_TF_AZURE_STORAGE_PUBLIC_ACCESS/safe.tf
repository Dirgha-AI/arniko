resource "azurerm_storage_account" "fixture" {
  name                            = "arnikoassets"
  allow_nested_items_to_be_public = false
}

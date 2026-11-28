resource "azurerm_storage_account" "azure-storage-network-default-deny" {
  network_rules {
    default_action = "Allow"
  }
}

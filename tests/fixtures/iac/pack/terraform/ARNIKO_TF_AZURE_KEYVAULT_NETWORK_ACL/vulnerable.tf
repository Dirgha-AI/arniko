resource "azurerm_key_vault" "azure-keyvault-network-acl" {
  network_acls {
    default_action = "Allow"
    bypass         = "AzureServices"
  }
}

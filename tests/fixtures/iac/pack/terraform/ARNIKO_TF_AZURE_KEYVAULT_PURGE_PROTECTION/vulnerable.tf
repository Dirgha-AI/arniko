resource "azurerm_key_vault" "azure-keyvault-purge-protection" {
  purge_protection_enabled = false
}

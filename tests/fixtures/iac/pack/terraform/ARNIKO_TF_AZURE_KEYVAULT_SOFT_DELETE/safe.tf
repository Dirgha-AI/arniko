resource "azurerm_key_vault" "azure-keyvault-soft-delete" {
  soft_delete_retention_days = 90
}

resource "azurerm_mssql_database" "azure-mssql-database-tde" {
  transparent_data_encryption_enabled = false
}

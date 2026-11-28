resource "azurerm_mssql_server" "azure-mssql-tls" {
  minimum_tls_version = "1.2"
}

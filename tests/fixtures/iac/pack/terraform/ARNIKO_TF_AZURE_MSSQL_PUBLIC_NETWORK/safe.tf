resource "azurerm_mssql_server" "azure-mssql-public-network" {
  public_network_access_enabled = false
}

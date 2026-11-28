resource "azurerm_postgresql_server" "azure-postgres-public-network" {
  public_network_access_enabled = false
}

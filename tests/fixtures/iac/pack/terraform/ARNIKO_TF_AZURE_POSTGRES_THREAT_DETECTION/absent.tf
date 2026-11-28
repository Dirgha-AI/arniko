resource "azurerm_postgresql_server" "azure-postgres-threat-detection" {
  administrator_login = "pgthreat"
}

resource "azurerm_sql_server" "azure-sql-threat-detection" {
  threat_detection_policy {
    state = "Disabled"
  }
}

resource "azurerm_postgresql_server" "azure-postgres-threat-detection" {
  threat_detection_policy {
    enabled = false
  }
}

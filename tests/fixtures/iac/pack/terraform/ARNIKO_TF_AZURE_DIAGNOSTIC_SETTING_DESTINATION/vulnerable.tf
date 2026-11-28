resource "azurerm_monitor_diagnostic_setting" "azure-diagnostic-setting-destination" {
  name               = "logs"
  target_resource_id = "/subscriptions/x/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv"

  enabled_log {
    category = "AuditEvent"
  }
}

resource "azurerm_monitor_diagnostic_setting" "azure-diagnostic-setting-destination" {
  name                       = "logs"
  target_resource_id         = "/subscriptions/x/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv"
  log_analytics_workspace_id = "/subscriptions/x/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law"

  enabled_log {
    category = "AuditEvent"
  }
}

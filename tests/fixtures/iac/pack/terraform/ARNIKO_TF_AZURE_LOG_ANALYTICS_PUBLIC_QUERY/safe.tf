resource "azurerm_log_analytics_workspace" "azure-log-analytics-public-query" {
  internet_query_access_type = "Disabled"
}

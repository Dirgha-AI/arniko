resource "azurerm_postgresql_server" "azure-postgres-tls" {
  ssl_minimal_tls_version_enforced = "TLSEnforcementDisabled"
}

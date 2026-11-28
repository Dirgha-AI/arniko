resource "azurerm_kubernetes_cluster" "azure-aks-rbac" {
  role_based_access_control_enabled = false
}

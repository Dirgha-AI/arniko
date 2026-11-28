resource "azurerm_kubernetes_cluster" "azure-aks-private-cluster" {
  private_cluster_enabled = false
}

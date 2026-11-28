resource "azurerm_kubernetes_cluster" "azure-aks-network-policy" {
  network_profile {
    network_plugin = "azure"
    network_policy = "calico"
  }
}

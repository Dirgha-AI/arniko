resource "azurerm_kubernetes_cluster" "azure-aks-authorized-ip-ranges" {
  api_server_access_profile {
    authorized_ip_ranges = ["203.0.113.0/24"]
  }
}

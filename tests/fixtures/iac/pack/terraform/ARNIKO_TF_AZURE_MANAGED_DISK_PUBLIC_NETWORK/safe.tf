resource "azurerm_managed_disk" "azure-managed-disk-public-network" {
  public_network_access_enabled = false
}

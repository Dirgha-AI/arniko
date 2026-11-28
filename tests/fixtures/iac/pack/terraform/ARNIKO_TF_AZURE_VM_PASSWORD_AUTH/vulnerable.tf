resource "azurerm_linux_virtual_machine" "azure-vm-password-auth" {
  disable_password_authentication = false
}

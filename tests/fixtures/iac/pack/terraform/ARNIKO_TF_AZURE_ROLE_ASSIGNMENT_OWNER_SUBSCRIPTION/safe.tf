resource "azurerm_role_assignment" "azure-role-assignment-owner-subscription" {
  role_definition_name = "Reader"
  scope                = "/subscriptions/00000000-1111-2222-3333-444444444444"
}

# Intentionally weak AKS config — conftest and Trivy should flag it.
resource "azurerm_kubernetes_cluster" "weak" {
  name                    = "aks-weak"
  location                = "southcentralus"
  resource_group_name     = "rg-weak"
  dns_prefix              = "aksweak"
  private_cluster_enabled = false

  default_node_pool {
    name       = "default"
    vm_size    = "Standard_D2s_v5"
    node_count = 1
  }

  identity {
    type = "SystemAssigned"
  }

  network_profile {
    network_plugin = "kubenet"
  }
}

# Hardened AKS baseline. Validate locally with: terraform init -backend=false && terraform validate
terraform {
  required_version = ">= 1.5"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
}

variable "subscription_id" { type = string }
variable "admin_group_object_ids" {
  description = "Entra ID group(s) that get cluster-admin through Azure RBAC"
  type        = list(string)
}
variable "location" {
  type    = string
  default = "southcentralus"
}

resource "azurerm_resource_group" "rg" {
  name     = "rg-seclab-aks"
  location = var.location
}

resource "azurerm_log_analytics_workspace" "law" {
  name                = "law-seclab-aks"
  location            = azurerm_resource_group.rg.location
  resource_group_name = azurerm_resource_group.rg.name
  sku                 = "PerGB2018"
  retention_in_days   = 90
}

resource "azurerm_kubernetes_cluster" "aks" {
  name                = "aks-seclab"
  location            = azurerm_resource_group.rg.location
  resource_group_name = azurerm_resource_group.rg.name
  dns_prefix          = "aksseclab"
  sku_tier            = "Standard"

  private_cluster_enabled           = true # API server not on the internet
  local_account_disabled            = true # no static kubeconfig admin; Entra ID only
  role_based_access_control_enabled = true
  azure_policy_enabled              = true # Gatekeeper-based Azure Policy add-on
  oidc_issuer_enabled               = true
  workload_identity_enabled         = true # pods get Entra tokens, no secrets in env vars
  image_cleaner_enabled             = true
  image_cleaner_interval_hours      = 48

  default_node_pool {
    name                         = "system"
    vm_size                      = "Standard_D4s_v5"
    node_count                   = 2
    only_critical_addons_enabled = true
  }

  identity {
    type = "SystemAssigned"
  }

  azure_active_directory_role_based_access_control {
    azure_rbac_enabled     = true
    admin_group_object_ids = var.admin_group_object_ids
  }

  network_profile {
    network_plugin = "azure"
    network_policy = "azure"
  }

  oms_agent {
    log_analytics_workspace_id = azurerm_log_analytics_workspace.law.id
  }

  microsoft_defender { # Defender for Containers runtime + vuln assessment
    log_analytics_workspace_id = azurerm_log_analytics_workspace.law.id
  }

  key_vault_secrets_provider { # Key Vault CSI driver
    secret_rotation_enabled = true
  }
}

# Control-plane audit logs -> Log Analytics -> Sentinel (see kql/aks-detections.kql)
resource "azurerm_monitor_diagnostic_setting" "aks_audit" {
  name                       = "aks-audit-to-law"
  target_resource_id         = azurerm_kubernetes_cluster.aks.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.law.id

  enabled_log {
    category = "kube-audit-admin"
  }
  enabled_log {
    category = "guard"
  }
}

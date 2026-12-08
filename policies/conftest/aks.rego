# Policy-as-code for AKS Terraform (run in CI before `terraform apply`).
package main

import rego.v1

# HCL2 parser may wrap blocks in lists — normalise both shapes.
as_list(x) := x if is_array(x)

as_list(x) := [x] if is_object(x)

aks contains [name, c] if {
	some name, r in input.resource.azurerm_kubernetes_cluster
	some c in as_list(r)
}

deny contains msg if {
	some pair in aks
	[name, c] := pair
	not c.private_cluster_enabled == true
	msg := sprintf("AKS %s: private_cluster_enabled must be true (API server exposed to internet)", [name])
}

deny contains msg if {
	some pair in aks
	[name, c] := pair
	not c.local_account_disabled == true
	msg := sprintf("AKS %s: local_account_disabled must be true (static admin kubeconfig bypasses Entra ID)", [name])
}

deny contains msg if {
	some pair in aks
	[name, c] := pair
	not azure_rbac(c)
	msg := sprintf("AKS %s: Entra ID + Azure RBAC block missing (azure_rbac_enabled = true)", [name])
}

azure_rbac(c) if {
	some b in as_list(c.azure_active_directory_role_based_access_control)
	b.azure_rbac_enabled == true
}

deny contains msg if {
	some pair in aks
	[name, c] := pair
	not c.azure_policy_enabled == true
	msg := sprintf("AKS %s: azure_policy_enabled must be true (admission guardrails)", [name])
}

deny contains msg if {
	some pair in aks
	[name, c] := pair
	not netpol(c)
	msg := sprintf("AKS %s: network_profile.network_policy must be azure, calico or cilium", [name])
}

netpol(c) if {
	some np in as_list(c.network_profile)
	np.network_policy in {"azure", "calico", "cilium"}
}

deny contains msg if {
	some pair in aks
	[name, c] := pair
	not c.microsoft_defender
	msg := sprintf("AKS %s: microsoft_defender block missing (no runtime threat detection)", [name])
}

warn contains msg if {
	some pair in aks
	[name, c] := pair
	not c.workload_identity_enabled == true
	msg := sprintf("AKS %s: consider workload_identity_enabled for secretless pod auth", [name])
}

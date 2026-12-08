# AKS & EKS Policy-as-Code

[![guardrails](https://github.com/mail2ramya17/aks-eks-policy-as-code/actions/workflows/guardrails.yml/badge.svg)](https://github.com/mail2ramya17/aks-eks-policy-as-code/actions/workflows/guardrails.yml)

This repo contains **hardened AKS and EKS baselines in Terraform**, **OPA/Rego guardrails** that block insecure cluster configurations in CI before they reach Azure or AWS, and **Sentinel KQL detections** for the AKS control plane.

```mermaid
flowchart LR
    PR[Pull request<br/>AKS / EKS Terraform] --> C{conftest<br/>Rego guardrails}
    C -->|violations| X[❌ Pipeline fails<br/>with the risk named]
    C -->|clean| V[terraform validate / plan] --> APPLY[apply]
    APPLY --> AKS[AKS: audit logs → Log Analytics → Sentinel KQL]
    APPLY --> EKS[EKS: audit logs + GuardDuty EKS protection]
```

## Guardrails (`policies/conftest/`)

| Platform | Rule | Risk if violated |
|---|---|---|
| AKS | `private_cluster_enabled = true` | API server exposed to the internet |
| AKS | `local_account_disabled = true` | Static admin kubeconfig bypasses Entra ID, MFA and Conditional Access |
| AKS | Entra ID + `azure_rbac_enabled` | No central identity or access reviews |
| AKS | `azure_policy_enabled = true` | No admission guardrails (Gatekeeper) |
| AKS | `network_policy` = azure / calico / cilium | Flat pod network, lateral movement |
| AKS | `microsoft_defender` block | No runtime threat detection |
| AKS (warn) | `workload_identity_enabled` | Secrets in pods instead of federated identity |
| EKS | `endpoint_public_access = false` | Public API endpoint (AWS default is **true**) |
| EKS | `encryption_config` for `secrets` with KMS | Kubernetes Secrets not envelope-encrypted |
| EKS | `audit` in `enabled_cluster_log_types` | No forensic trail of API calls |
| KMS | `enable_key_rotation = true` | Long-lived key material |

The policies handle both HCL2 parser shapes (blocks as objects or as lists), so they hold up across conftest versions.

## Results
```
Hardened terraform/aks + terraform/eks  → 0 failures
terraform validate                      → Success (azurerm ~> 4.0, aws ~> 5.60)

Insecure examples (terraform/insecure)  → 22 tests, 11 passed, 1 warning, 10 failures
FAIL  AKS weak: Entra ID + Azure RBAC block missing
FAIL  AKS weak: azure_policy_enabled must be true
FAIL  AKS weak: local_account_disabled must be true
FAIL  AKS weak: microsoft_defender block missing
FAIL  AKS weak: network_profile.network_policy must be azure, calico or cilium
FAIL  AKS weak: private_cluster_enabled must be true
FAIL  EKS weak: control-plane "audit" logging must be enabled
FAIL  EKS weak: encryption_config for "secrets" with a KMS key is required
FAIL  EKS weak: vpc_config.endpoint_public_access must be false
FAIL  KMS key weak: enable_key_rotation must be true
WARN  AKS weak: consider workload_identity_enabled
```

## Hardened baselines
**AKS** (`terraform/aks`): private cluster, Entra ID-only access with Azure RBAC, Azure Policy add-on, workload identity + OIDC issuer, Azure CNI network policy, Defender for Containers, Key Vault CSI with rotation, image cleaner, and `kube-audit-admin` + `guard` logs sent to Log Analytics.

**EKS** (`terraform/eks`): private endpoint only, KMS envelope encryption for Secrets with key rotation, all five control-plane log types, access entries (`authentication_mode = "API"`) instead of the `aws-auth` ConfigMap, and GuardDuty EKS audit-log and runtime monitoring.

## Sentinel KQL (`kql/aks-detections.kql`)
1. `kubectl exec` into pods
2. New bindings to `cluster-admin`
3. Privileged, hostPath or hostPID pod creation attempts
4. Bursts of 403s per identity (RBAC probing with a stolen token)

## Run locally
```bash
conftest test terraform/aks/main.tf terraform/eks/main.tf -p policies/conftest --parser hcl2
conftest test terraform/insecure/*.tf -p policies/conftest --parser hcl2
(cd terraform/aks && terraform init -backend=false && terraform validate)
(cd terraform/eks && terraform init -backend=false && terraform validate)
```
The same Rego approach runs at admission time inside the cluster with Gatekeeper. See [k8s-cloud-security-lab](https://github.com/mail2ramya17/k8s-cloud-security-lab).

---
**Ramya Kanderi**, Senior Application Security & DevSecOps Engineer · [LinkedIn](https://linkedin.com/in/ramya-kanderi)

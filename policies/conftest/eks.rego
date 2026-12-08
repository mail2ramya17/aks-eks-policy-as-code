# Policy-as-code for EKS / KMS Terraform.
package main

import rego.v1

eks contains [name, c] if {
	some name, r in input.resource.aws_eks_cluster
	some c in as_list(r)
}

kms contains [name, k] if {
	some name, r in input.resource.aws_kms_key
	some k in as_list(r)
}

deny contains msg if {
	some pair in eks
	[name, c] := pair
	not private_endpoint(c)
	msg := sprintf("EKS %s: vpc_config.endpoint_public_access must be false (AWS default is true)", [name])
}

private_endpoint(c) if {
	some v in as_list(c.vpc_config)
	v.endpoint_public_access == false
}

deny contains msg if {
	some pair in eks
	[name, c] := pair
	not secrets_encrypted(c)
	msg := sprintf("EKS %s: encryption_config for \"secrets\" with a KMS key is required", [name])
}

secrets_encrypted(c) if {
	some e in as_list(c.encryption_config)
	"secrets" in e.resources
}

deny contains msg if {
	some pair in eks
	[name, c] := pair
	not "audit" in object.get(c, "enabled_cluster_log_types", [])
	msg := sprintf("EKS %s: control-plane \"audit\" logging must be enabled", [name])
}

deny contains msg if {
	some pair in kms
	[name, k] := pair
	not k.enable_key_rotation == true
	msg := sprintf("KMS key %s: enable_key_rotation must be true", [name])
}

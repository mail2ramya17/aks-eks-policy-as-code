# Intentionally weak EKS config — conftest and Trivy should flag it.
resource "aws_kms_key" "weak" {
  description = "no rotation"
}

resource "aws_eks_cluster" "weak" {
  name     = "eks-weak"
  role_arn = "arn:aws:iam::111122223333:role/eks"

  vpc_config {
    subnet_ids             = ["subnet-aaa", "subnet-bbb"]
    endpoint_public_access = true
    public_access_cidrs    = ["0.0.0.0/0"]
  }

  enabled_cluster_log_types = ["api"]
}

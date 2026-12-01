variable "project_id" {
  description = "Target GCP Housing Project ID that hosts shared Cloud Run services, AlloyDB Express clusters, and GCS state."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.project_id))
    error_message = "project_id must be a valid 6..30 character GCP project ID."
  }
}

variable "org_id" {
  description = "Optional Google Cloud Organization ID (numeric, e.g. '123456789012'). Required only when `tag_parent_project = false`."
  type        = string
  default     = ""
}

variable "tag_parent_project" {
  description = "Parent immutable `vibe-owner` and `vibe-app` TagKeys directly to `projects/<project_id>` so Project Owners do not need Organization-wide `roles/resourcemanager.tagAdmin`."
  type        = bool
  default     = true
}

variable "org_tag_namespace" {
  description = "Tag namespace prefix (`<project_id>` when project-parented, or `<org_id>` when org-parented) used in IAM `resource.matchTag`."
  type        = string
  default     = ""
}

variable "region" {
  description = "Primary GCP region for Cloud Run, Artifact Registry, GCS, and AlloyDB Express clusters (must be an AlloyDB Express-supported region such as us-west1, europe-west2, asia-southeast1)."
  type        = string
  default     = "us-west1"

  validation {
    condition = contains([
      "us-west1",
      "europe-west2",
      "asia-east1",
      "asia-east2",
      "asia-northeast1",
      "asia-southeast1",
      "australia-southeast1",
    ], var.region)
    error_message = "AlloyDB Express currently supports: us-west1, europe-west2, asia-east1, asia-east2, asia-northeast1, asia-southeast1, australia-southeast1 (choosing an unsupported region like us-central1 fails with 'Failed to perform tenant project creation')."
  }
}

variable "vpc_network_name" {
  description = "Name of the isolated VPC inside the housing project."
  type        = string
  default     = "vibe-shared-vpc"
}

variable "egress_subnet_cidr" {
  description = "Direct VPC Egress subnet CIDR for Cloud Run services (pod-to-pod traffic denied)."
  type        = string
  default     = "10.128.0.0/20"
}

variable "psc_subnet_cidr" {
  description = "Private Service Connect subnet CIDR for AlloyDB Express endpoints."
  type        = string
  default     = "10.129.0.0/20"
}

variable "state_bucket_name" {
  description = "Hierarchical Namespace GCS bucket name. Leave empty to default to `<project_id>-vibe-state` (globally unique)."
  type        = string
  default     = ""
}

variable "workforce_pool_id" {
  description = "Workforce Identity Pool ID (or 'google-workspace' if builders authenticate directly as Google Workspace users)."
  type        = string
  default     = "vibe-workforce"
}

variable "provisioner_image" {
  description = "Optional container image URI to deploy the IAP-protected `vibe-provisioner` MCP service on Cloud Run."
  type        = string
  default     = ""
}

variable "enforce_project_org_policies" {
  description = "Whether to attach project-scoped Org Policies disabling SA key downloads and external VM IPs."
  type        = bool
  default     = true
}

variable "enable_iam_deny_policy" {
  description = "Attach IAM v2 Deny Policy blocking non-broker Cloud Build/IAM/Tag writes (Theorem T7). Requires Organization-level `roles/iam.denyAdmin` (`roles/owner` on a project cannot grant `denyAdmin`)."
  type        = bool
  default     = false
}

variable "admin_exception_principals" {
  description = "Optional IAM v2 principal URIs (e.g. 'principal://goog/subject/admin@example.com') exempted from the project IAM Deny Policy for break-glass/bootstrap administration."
  type        = list(string)
  default     = []
}


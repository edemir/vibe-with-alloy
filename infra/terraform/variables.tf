variable "project_id" {
  description = "Target GCP Housing Project ID that hosts shared Cloud Run services, AlloyDB Express clusters, and GCS state."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.project_id))
    error_message = "project_id must be a valid 6..30 character GCP project ID."
  }
}

variable "org_id" {
  description = "Google Cloud Organization ID (numeric, e.g. '123456789012') owning immutable Resource Manager Tags."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{6,25}$", var.org_id))
    error_message = "org_id must be a numeric Google Cloud Organization ID."
  }
}

variable "org_tag_namespace" {
  description = "Organization Tag namespace prefix (typically the numeric org_id or org short name) used in IAM `resource.matchTag`."
  type        = string
  default     = ""
}

variable "region" {
  description = "Primary GCP region for Cloud Run, Artifact Registry, GCS, and AlloyDB Express clusters."
  type        = string
  default     = "us-west1"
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

variable "project_id" {
  description = "Target GCP Housing Project ID that hosts shared Cloud Run services, AlloyDB Express clusters, and GCS state."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.project_id))
    error_message = "project_id must be a valid 6..30 character GCP project ID."
  }
}

variable "region" {
  description = "Primary GCP region for Cloud Run, Artifact Registry, GCS, and AlloyDB Express clusters."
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
    error_message = "AlloyDB Express currently supports: us-west1, europe-west2, asia-east1, asia-east2, asia-northeast1, asia-southeast1, australia-southeast1."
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
  description = "Hierarchical Namespace GCS bucket name. Leave empty to default to `<project_id>-vibe-state`."
  type        = string
  default     = ""
}

variable "enforce_project_org_policies" {
  description = "Whether to attach project-scoped Org Policies disabling SA key downloads and external VM IPs."
  type        = bool
  default     = true
}

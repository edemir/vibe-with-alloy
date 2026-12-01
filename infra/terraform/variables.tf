variable "project_id" {
  description = "Shared GCP host project ID for Vibe Factory (`prj-vibe-factory`)."
  type        = string
  default     = "prj-vibe-factory"
}

variable "org_id" {
  description = "Google Cloud Organization ID (numeric) owning immutable Resource Manager Tags."
  type        = string
}

variable "region" {
  description = "Primary GCP region for Cloud Run and AlloyDB Express clusters."
  type        = string
  default     = "us-west1"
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
  description = "Single Hierarchical Namespace GCS bucket hosting tenant Managed Folders and cryo backups."
  type        = string
  default     = "vibe-factory-state"
}

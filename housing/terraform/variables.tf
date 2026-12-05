variable "org_slug" {
  description = "Short org name; the generated builder skill is called `<org_slug>-vibe-workgroup`."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,20}[a-z0-9]$", var.org_slug))
    error_message = "org_slug must be 3..22 lowercase letters, digits or dashes."
  }
}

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

variable "publisher_image" {
  description = "Digest-pinned vibe-publisher image (`<region>-docker.pkg.dev/<project>/vibe-apps/vibe-publisher@sha256:...`). Leave empty on the first apply, build the image, then re-apply."
  type        = string
  default     = ""

  validation {
    condition     = var.publisher_image == "" || can(regex("@sha256:[0-9a-f]{64}$", var.publisher_image))
    error_message = "publisher_image must be pinned by digest (@sha256:...)."
  }
}

variable "builder_principals" {
  description = "Who may publish apps (granted ONLY roles/run.invoker on vibe-publisher), e.g. [\"group:vibe-builders@acme.com\"]."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for p in var.builder_principals : can(regex("^(user|group|domain):[^\\s]+$", p))])
    error_message = "builder_principals must be user:, group: or domain: principals (never allUsers / allAuthenticatedUsers)."
  }
}

variable "allowed_email_domains" {
  description = "Company email domains whose verified users may publish and receive shares, e.g. [\"acme.com\"]."
  type        = list(string)

  validation {
    condition     = length(var.allowed_email_domains) > 0 && alltrue([for d in var.allowed_email_domains : can(regex("^[a-z0-9-]+(\\.[a-z0-9-]+)+$", d))])
    error_message = "allowed_email_domains must list at least one lowercase domain."
  }
}

variable "team_share_principal" {
  description = "Principal used when a builder shares an app with \"team\" (e.g. group:vibe-team@acme.com). Empty disables team sharing."
  type        = string
  default     = ""

  validation {
    condition     = var.team_share_principal == "" || can(regex("^(group|domain):[^\\s]+$", var.team_share_principal))
    error_message = "team_share_principal must be a group: or domain: principal."
  }
}

variable "admin_contact" {
  description = "Plain-English contact (Slack channel or email) shown to builders who get a 403 from vibe-publisher."
  type        = string
  default     = ""
}

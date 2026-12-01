# ============================================================================
# Housing Project Bootstrap (`infra/terraform/main.tf`)
#
# Provisions ANY customer GCP project (`var.project_id`) as a governed
# Multi-Tenant Vibe Housing Project enforcing Z3 Theorems T1-T7:
#   1. Pre-warmed AlloyDB Service Agent Vertex AI IAM (`0s` delay on ~2s births)
#   2. Dedicated VPC + Cloud Run East-West DENY firewall (`T3`)
#   3. Globally unique `<project_id>-vibe-state` HNS GCS bucket (`public_access_prevention = enforced`)
#   4. Project-level Org Policies blocking SA JSON key creation
#   5. Least-privilege `VibeBuilderScopedDeveloper` custom role + Broker SAs
#   6. IAM Deny Policy blocking direct `cloudbuild.builds.create` & `setIamPolicy` (`T7`)
#   7. Optional IAP-protected `vibe-provisioner` Cloud Run control-plane service
# ============================================================================

terraform {
  required_version = ">= 1.7.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 6.0.0"
    }
    google-beta = {
      source  = "hashicorp/google-beta"
      version = ">= 6.0.0"
    }
  }
}

provider "google" {
  project               = var.project_id
  billing_project       = var.project_id
  user_project_override = true
  region                = var.region
}

provider "google-beta" {
  project               = var.project_id
  billing_project       = var.project_id
  user_project_override = true
  region                = var.region
}

data "google_project" "vibe_host" {
  project_id = var.project_id
}

locals {
  state_bucket_name = var.state_bucket_name != "" ? var.state_bucket_name : "${var.project_id}-vibe-state"
  tag_parent        = var.tag_parent_project ? "projects/${var.project_id}" : "organizations/${var.org_id}"
  tag_namespace     = var.org_tag_namespace != "" ? var.org_tag_namespace : (var.tag_parent_project ? var.project_id : var.org_id)
  egress_subnet     = "vibe-egress-${var.region}"
  psc_subnet        = "vibe-psc-${var.region}"

  required_apis = [
    "alloydb.googleapis.com",
    "aiplatform.googleapis.com",
    "artifactregistry.googleapis.com",
    "cloudbuild.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "cloudscheduler.googleapis.com",
    "compute.googleapis.com",
    "dns.googleapis.com",
    "eventarc.googleapis.com",
    "iam.googleapis.com",
    "iamcredentials.googleapis.com",
    "iap.googleapis.com",
    "monitoring.googleapis.com",
    "networkconnectivity.googleapis.com",
    "orgpolicy.googleapis.com",
    "run.googleapis.com",
    "servicenetworking.googleapis.com",
    "storage.googleapis.com",
    "workflows.googleapis.com",
  ]
}

# 1. Enable Required GCP Services
resource "google_project_service" "apis" {
  for_each           = toset(local.required_apis)
  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

# 2. Pre-Warmed AlloyDB & IAP Service Agents (`0s` IAM Delay on ~2s Express Birth & Declarative `--iap` Rollouts!)
resource "google_project_service_identity" "alloydb_sa" {
  provider   = google-beta
  project    = var.project_id
  service    = "alloydb.googleapis.com"
  depends_on = [google_project_service.apis]
}

resource "google_project_iam_member" "alloydb_vertex_user" {
  project = var.project_id
  role    = "roles/aiplatform.user"
  member  = "serviceAccount:${google_project_service_identity.alloydb_sa.email}"
}

resource "google_project_service_identity" "iap_sa" {
  provider   = google-beta
  project    = var.project_id
  service    = "iap.googleapis.com"
  depends_on = [google_project_service.apis]
}

resource "google_project_iam_member" "iap_run_invoker" {
  project = var.project_id
  role    = "roles/run.invoker"
  member  = "serviceAccount:${google_project_service_identity.iap_sa.email}"
}

# 3. Project-Scoped Organization Policies (Zero Static Keys, Zero Public VMs)
resource "google_org_policy_policy" "disable_sa_key_creation" {
  count  = var.enforce_project_org_policies ? 1 : 0
  name   = "projects/${var.project_id}/policies/iam.disableServiceAccountKeyCreation"
  parent = "projects/${var.project_id}"

  spec {
    rules {
      enforce = "TRUE"
    }
  }
  depends_on = [google_project_service.apis]
}

resource "google_org_policy_policy" "disable_vm_external_ip" {
  count  = var.enforce_project_org_policies ? 1 : 0
  name   = "projects/${var.project_id}/policies/compute.vmExternalIpAccess"
  parent = "projects/${var.project_id}"

  spec {
    rules {
      deny_all = "TRUE"
    }
  }
  depends_on = [google_project_service.apis]
}

# 4. Housing VPC + Zero East-West Lateral Movement Firewalls (Theorem T3)
resource "google_compute_network" "vibe_vpc" {
  name                    = var.vpc_network_name
  auto_create_subnetworks = false
  depends_on              = [google_project_service.apis]
}

resource "google_compute_subnetwork" "cloudrun_egress" {
  name                     = local.egress_subnet
  ip_cidr_range            = var.egress_subnet_cidr
  region                   = var.region
  network                  = google_compute_network.vibe_vpc.id
  private_ip_google_access = true
}

resource "google_compute_subnetwork" "alloydb_psc" {
  name                     = local.psc_subnet
  ip_cidr_range            = var.psc_subnet_cidr
  region                   = var.region
  network                  = google_compute_network.vibe_vpc.id
  private_ip_google_access = true
}

resource "google_compute_firewall" "deny_east_west_pods" {
  name               = "vibe-deny-east-west-pods"
  network            = google_compute_network.vibe_vpc.name
  direction          = "EGRESS"
  priority           = 900
  source_ranges      = [var.egress_subnet_cidr]
  destination_ranges = [var.egress_subnet_cidr]

  deny {
    protocol = "all"
  }
}

resource "google_compute_firewall" "allow_egress_to_alloydb_psc" {
  name               = "vibe-allow-cloudrun-to-alloydb-psc"
  network            = google_compute_network.vibe_vpc.name
  direction          = "EGRESS"
  priority           = 800
  source_ranges      = [var.egress_subnet_cidr]
  destination_ranges = [var.psc_subnet_cidr]

  allow {
    protocol = "tcp"
    ports    = ["5432"]
  }
}

resource "google_network_connectivity_service_connection_policy" "alloydb_psc" {
  name          = "vibe-alloydb-psc-${var.region}"
  location      = var.region
  service_class = "google-cloud-alloydb"
  description   = "Automated Private Service Connect endpoint allocation for AlloyDB Express slices."
  network       = google_compute_network.vibe_vpc.id

  psc_config {
    subnetworks = [google_compute_subnetwork.alloydb_psc.id]
  }

  depends_on = [google_project_service.apis]
}


# 5. Hierarchical Namespace GCS Bucket (Tenant Managed Folders + Coldline Cryo)
resource "google_storage_bucket" "vibe_state" {
  name                        = local.state_bucket_name
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  hierarchical_namespace {
    enabled = true
  }

  lifecycle_rule {
    condition {
      matches_prefix = ["cryo/"]
      age            = 1
    }
    action {
      type          = "SetStorageClass"
      storage_class = "COLDLINE"
    }
  }

  depends_on = [google_project_service.apis]
}

# 6. Artifact Registry Repositories (App Containers + Golden PgBouncer Sidecar)
resource "google_artifact_registry_repository" "vibe_apps" {
  location      = var.region
  repository_id = "vibe-apps"
  format        = "DOCKER"
  description   = "Immutable @sha256 vibe-coded application containers deployed via Deploy Broker."
  depends_on    = [google_project_service.apis]
}

resource "google_artifact_registry_repository" "golden_sidecars" {
  location      = var.region
  repository_id = "golden-sidecars"
  format        = "DOCKER"
  description   = "Platform-vetted PgBouncer 1.23 sidecar image enforcing max_connections <= 135."
  depends_on    = [google_project_service.apis]
}

# 7. Immutable Resource Manager Tag Keys (Dual-Key ABAC — Theorem T1)
resource "google_tags_tag_key" "vibe_owner" {
  parent      = local.tag_parent
  short_name  = "vibe-owner"
  description = "Immutable hyphen-free owner_slug bound by vibe-provisioner (Theorem T1)."
  depends_on  = [google_project_service.apis]
}

resource "google_tags_tag_key" "vibe_app" {
  parent      = local.tag_parent
  short_name  = "vibe-app"
  description = "Canonical app_slug bound by vibe-provisioner."
  depends_on  = [google_project_service.apis]
}

# 8. Least-Privilege Custom Builder Role (Zero `delete`, `setIamPolicy`, `actAs`, `tagBindings`)
resource "google_project_iam_custom_role" "vibe_builder_scoped" {
  role_id     = "VibeBuilderScopedDeveloper"
  title       = "Vibe Builder Scoped Developer"
  description = "Read/connect strictly under dual-key ABAC CEL (`vibe--<owner>--` + Tag)."
  permissions = [
    "alloydb.clusters.get",
    "alloydb.instances.get",
    "alloydb.instances.connect",
    "run.services.get",
    "run.revisions.get",
    "logging.logEntries.list",
  ]
}

# 9. Privileged Broker Identities (Control Plane & Deploy Broker ONLY)
resource "google_service_account" "vibe_provisioner" {
  account_id   = "sa-vibe-provisioner"
  display_name = "Vibe Provisioner MCP Control Plane"
}

resource "google_service_account" "vibe_deployer" {
  account_id   = "sa-vibe-deployer"
  display_name = "Vibe Cloud Build Deploy Broker"
}

resource "google_service_account" "vibe_day2_ops" {
  account_id   = "sa-vibe-day2-ops"
  display_name = "Vibe Day-2 Autonomous Ops (IAP-Gated Backup, Cryo-Freeze, Graduation)"
}

resource "google_project_iam_member" "deployer_roles" {
  for_each = toset([
    "roles/run.admin",
    "roles/artifactregistry.writer",
    "roles/alloydb.client",
    "roles/storage.objectAdmin",
    "roles/iam.serviceAccountUser",
    "roles/logging.logWriter",
  ])
  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.vibe_deployer.email}"
}

resource "google_project_iam_member" "provisioner_roles" {
  for_each = toset([
    "roles/alloydb.admin",
    "roles/alloydb.databaseUser",          # IAM-based `alloydbsuperuser` DB login for platform_bootstrap_v2.sql
    "roles/cloudbuild.builds.editor",      # ONLY vibe-provisioner may submit Cloud Build jobs!
    "roles/compute.networkAdmin",          # PSC forwarding rule & endpoint management
    "roles/dns.admin",                     # Private DNS zone/record binding for PSC pscDnsName
    "roles/iam.serviceAccountAdmin",
    "roles/resourcemanager.tagUser",
    "roles/serviceusage.serviceUsageConsumer",
    "roles/storage.admin",
  ])
  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.vibe_provisioner.email}"
}

resource "google_project_iam_member" "day2_ops_roles" {
  for_each = toset([
    "roles/alloydb.admin",
    "roles/monitoring.viewer",
    "roles/storage.objectAdmin",
    "roles/workflows.invoker",
  ])
  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.vibe_day2_ops.email}"
}

# 10. Optional IAP-Protected `vibe-provisioner` Cloud Run Service
resource "google_cloud_run_v2_service" "vibe_provisioner_mcp" {
  provider     = google-beta
  count        = var.provisioner_image != "" ? 1 : 0
  name         = "vibe-provisioner"
  location     = var.region
  launch_stage = "BETA"
  iap_enabled  = true

  template {
    service_account = google_service_account.vibe_provisioner.email
    containers {
      image = var.provisioner_image
      env {
        name  = "VIBE_PROJECT_ID"
        value = var.project_id
      }
      env {
        name  = "VIBE_REGION"
        value = var.region
      }
      env {
        name  = "VIBE_STATE_BUCKET"
        value = google_storage_bucket.vibe_state.name
      }
      env {
        name  = "VIBE_ORG_TAG_NAMESPACE"
        value = local.tag_namespace
      }
      env {
        name  = "VIBE_WORKFORCE_POOL"
        value = var.workforce_pool_id
      }
    }
  }
  depends_on = [google_project_service.apis]
}

# 11. Hard IAM Deny Policy (Overrides any accidental project Allow grant — Theorem T7)
resource "google_iam_deny_policy" "vibe_block_builder_escalation" {
  provider     = google-beta
  count        = var.enable_iam_deny_policy ? 1 : 0
  parent       = urlencode("cloudresourcemanager.googleapis.com/projects/${data.google_project.vibe_host.number}")
  name         = "vibe-block-direct-build-and-iam-tamper"
  display_name = "Block direct Cloud Build submission, IAP policy changes, and tag tampering"

  rules {
    description = "Only broker SAs may trigger Cloud Build, alter Cloud Run IAM, or mutate tags."
    deny_rule {
      denied_principals = ["principalSet://goog/public:all"]
      exception_principals = concat([
        "principal://iam.googleapis.com/projects/${data.google_project.vibe_host.number}/serviceAccounts/${google_service_account.vibe_provisioner.email}",
        "principal://iam.googleapis.com/projects/${data.google_project.vibe_host.number}/serviceAccounts/${google_service_account.vibe_deployer.email}",
        "principal://iam.googleapis.com/projects/${data.google_project.vibe_host.number}/serviceAccounts/${google_service_account.vibe_day2_ops.email}",
      ], var.admin_exception_principals)
      denied_permissions = [
        "cloudbuild.googleapis.com/builds.create",
        "run.googleapis.com/services.setIamPolicy",
        "cloudresourcemanager.googleapis.com/tagBindings.create",
        "cloudresourcemanager.googleapis.com/tagBindings.delete",
      ]
    }
  }
  depends_on = [google_project_service.apis]
}


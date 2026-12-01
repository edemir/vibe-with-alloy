# ============================================================================
# Housing Project Bootstrap (`infra/terraform/main.tf`)
#
# Provisions a shared GCP Vibe Housing Project:
#   1. Pre-warmed AlloyDB & Cloud Run IAP Service Agents (`0s` propagation delay)
#   2. Project-scoped Org Policies blocking SA JSON keys & public VM IPs
#   3. Shared VPC + Cloud Run East-West DENY firewall + AlloyDB Auto-PSC Policy
#   4. Hierarchical Namespace GCS bucket (`<project_id>-vibe-state`, no public access)
#   5. Artifact Registry (`vibe-apps`) + `sa-vibe-provisioner` / `sa-vibe-deployer` SAs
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

locals {
  state_bucket_name = var.state_bucket_name != "" ? var.state_bucket_name : "${var.project_id}-vibe-state"
  egress_subnet     = "vibe-egress-${var.region}"
  psc_subnet        = "vibe-psc-${var.region}"

  required_apis = [
    "alloydb.googleapis.com",
    "aiplatform.googleapis.com",
    "artifactregistry.googleapis.com",
    "cloudbuild.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "compute.googleapis.com",
    "dns.googleapis.com",
    "iam.googleapis.com",
    "iamcredentials.googleapis.com",
    "iap.googleapis.com",
    "networkconnectivity.googleapis.com",
    "orgpolicy.googleapis.com",
    "run.googleapis.com",
    "servicenetworking.googleapis.com",
    "storage.googleapis.com",
  ]
}

# 1. Enable Required GCP Services
resource "google_project_service" "apis" {
  for_each           = toset(local.required_apis)
  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

# 2. Pre-Warmed AlloyDB & IAP Service Agents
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

# 4. Housing VPC + Zero East-West Lateral Movement Firewalls + Auto-PSC Policy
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

# 5. Hierarchical Namespace GCS Bucket (Tenant Managed Folders)
resource "google_storage_bucket" "vibe_state" {
  name                        = local.state_bucket_name
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  hierarchical_namespace {
    enabled = true
  }

  depends_on = [google_project_service.apis]
}

# 6. Artifact Registry Repository (Immutable @sha256 App Containers)
resource "google_artifact_registry_repository" "vibe_apps" {
  location      = var.region
  repository_id = "vibe-apps"
  format        = "DOCKER"
  description   = "Immutable @sha256 vibe-coded application containers."
  depends_on    = [google_project_service.apis]
}

# 7. Isolated Cloud Build Staging Managed Folder (Zero Access to `tenants/*`)
resource "google_storage_managed_folder" "cloudbuild_staging" {
  bucket        = google_storage_bucket.vibe_state.name
  name          = "cloudbuild-staging/"
  force_destroy = true
}

# 8. Least-Privilege Housing Build & Schema-Migration Service Accounts
resource "google_service_account" "vibe_provisioner" {
  account_id   = "sa-vibe-provisioner"
  display_name = "Vibe VPC Schema Bootstrap & Migration Runner"
}

resource "google_service_account" "vibe_deployer" {
  account_id   = "sa-vibe-deployer"
  display_name = "Vibe Cloud Build Image Builder"
}

# `sa-vibe-deployer` ONLY builds & pushes immutable container images:
#   - ZERO `roles/iam.serviceAccountUser` (blocks transitive `actAs` escalation)
#   - ZERO `roles/run.admin` or `roles/alloydb.client`
#   - ZERO project/bucket-wide GCS access (scoped strictly to `cloudbuild-staging/`)
resource "google_project_iam_member" "deployer_roles" {
  for_each = toset([
    "roles/artifactregistry.writer",
    "roles/logging.logWriter",
  ])
  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.vibe_deployer.email}"
}

resource "google_storage_managed_folder_iam_member" "deployer_staging_access" {
  bucket         = google_storage_bucket.vibe_state.name
  managed_folder = google_storage_managed_folder.cloudbuild_staging.name
  role           = "roles/storage.objectAdmin"
  member         = "serviceAccount:${google_service_account.vibe_deployer.email}"
}

# `sa-vibe-provisioner` ONLY connects to clusters that explicitly grant it an IAM DB user:
#   - ZERO `roles/alloydb.admin` (cannot delete clusters or alter cluster IAM)
#   - ZERO project/bucket-wide GCS access (snapshot access granted per tenant folder)
resource "google_project_iam_member" "provisioner_roles" {
  for_each = toset([
    "roles/alloydb.client",
    "roles/alloydb.databaseUser",
    "roles/serviceusage.serviceUsageConsumer",
    "roles/logging.logWriter",
  ])
  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.vibe_provisioner.email}"
}

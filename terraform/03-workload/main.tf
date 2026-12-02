###############################################################################
# Stack 03 - PHI workload (runs in the phi-workload account)
###############################################################################

terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.80, < 6.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.4"
    }
  }
}

provider "aws" {
  region  = var.region
  profile = var.aws_profile

  assume_role {
    role_arn     = "arn:aws:iam::${var.workload_account_id}:role/${var.member_admin_role_name}"
    session_name = "terraform-phi-workload"
  }

  default_tags {
    tags = {
      Project            = "hipaa-phi-platform"
      ManagedBy          = "terraform"
      Stack              = "03-workload"
      DataClassification = "PHI-synthetic"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
data "aws_partition" "current" {}

locals {
  name       = var.name_prefix
  account_id = data.aws_caller_identity.current.account_id
  region     = data.aws_region.current.name
  suffix     = "${local.account_id}-${local.region}"

  bucket_names = {
    access_logs    = "${local.name}-access-logs-${local.suffix}"
    raw            = "${local.name}-raw-${local.suffix}"
    deid           = "${local.name}-deid-${local.suffix}"
    athena_results = "${local.name}-athena-results-${local.suffix}"
    forensics      = "${local.name}-forensics-${local.suffix}"
    data_trail     = "${local.name}-data-trail-${local.suffix}"
    config         = "${local.name}-config-${local.suffix}"
  }

  data_trail_name = "${local.name}-phi-data-events"
  data_trail_arn  = "arn:${data.aws_partition.current.partition}:cloudtrail:${local.region}:${local.account_id}:trail/${local.data_trail_name}"

  # Roles the incident-response playbook must never quarantine.
  protected_roles = [var.member_admin_role_name]

  # A decoy object. No real job ever reads it, so ANY read is an incident.
  honeytoken_key = "archive/2019/full-patient-export.json"

  lambda_runtime = "python3.12"
}

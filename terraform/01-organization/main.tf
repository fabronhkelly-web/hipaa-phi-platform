###############################################################################
# Stack 01 - Organization foundation (runs in the MANAGEMENT account)
#
# Creates:
#   - Two OUs: Security-PHI and Workloads-PHI
#   - Two member accounts: phi-log-archive and phi-workload
#   - Four Service Control Policies (SCPs) attached to both OUs
###############################################################################

terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.80, < 6.0"
    }
  }
}

provider "aws" {
  region  = var.region
  profile = var.aws_profile

  default_tags {
    tags = {
      Project   = "hipaa-phi-platform"
      ManagedBy = "terraform"
      Stack     = "01-organization"
    }
  }
}

data "aws_organizations_organization" "this" {}

locals {
  root_id = data.aws_organizations_organization.this.roots[0].id

  # The role AWS Organizations creates in every new member account.
  # SCPs below exempt it so Terraform (and you, the admin) can still manage
  # the security services. Every other principal is blocked.
  admin_role_arn_pattern = "arn:aws:iam::*:role/${var.member_admin_role_name}"
}

# ----------------------------------------------------------------------------
# Organizational Units
# ----------------------------------------------------------------------------
resource "aws_organizations_organizational_unit" "security" {
  # "-PHI" suffix: OU names must be unique under the root, and the landing-zone
  # project in the same organization already has an OU named "Security".
  name      = "Security-PHI"
  parent_id = local.root_id
}

resource "aws_organizations_organizational_unit" "workloads" {
  name      = "Workloads-PHI"
  parent_id = local.root_id
}

# ----------------------------------------------------------------------------
# Member accounts
# close_on_deletion = true means `terraform destroy` CLOSES the account.
# A closed account stays SUSPENDED for 90 days and its email can't be reused.
# ----------------------------------------------------------------------------
resource "aws_organizations_account" "log_archive" {
  name                       = "phi-log-archive"
  email                      = var.log_archive_email
  parent_id                  = aws_organizations_organizational_unit.security.id
  role_name                  = var.member_admin_role_name
  iam_user_access_to_billing = "DENY"
  close_on_deletion          = true

  lifecycle {
    # AWS does not return these two values after creation, so ignoring them
    # stops Terraform from trying to recreate the account on every plan.
    ignore_changes = [role_name, iam_user_access_to_billing]
  }
}

resource "aws_organizations_account" "workload" {
  name                       = "phi-workload"
  email                      = var.workload_email
  parent_id                  = aws_organizations_organizational_unit.workloads.id
  role_name                  = var.member_admin_role_name
  iam_user_access_to_billing = "DENY"
  close_on_deletion          = true

  lifecycle {
    ignore_changes = [role_name, iam_user_access_to_billing]
  }
}

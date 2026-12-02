variable "aws_profile" {
  description = "AWS CLI profile (IAM Identity Center / SSO) for the MANAGEMENT account."
  type        = string
  default     = "mgmt"
}

variable "region" {
  description = "Home region for the project."
  type        = string
  default     = "us-east-1"
}

variable "allowed_regions" {
  description = "Regions member accounts may use. Keep us-east-1 in the list."
  type        = list(string)
  default     = ["us-east-1", "us-west-2"]
}

variable "member_admin_role_name" {
  description = "Admin role AWS Organizations creates inside each new account."
  type        = string
  default     = "OrganizationAccountAccessRole"
}

variable "log_archive_email" {
  description = "Unique email for the log archive account (Gmail plus-addressing works: you+phi-logs@gmail.com)."
  type        = string
}

variable "workload_email" {
  description = "Unique email for the PHI workload account (for example you+phi-workload@gmail.com)."
  type        = string
}

variable "aws_profile" {
  description = "AWS CLI profile (SSO) for the MANAGEMENT account."
  type        = string
  default     = "mgmt"
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "log_archive_account_id" {
  description = "From stack 01 output: log_archive_account_id"
  type        = string
}

variable "member_admin_role_name" {
  type    = string
  default = "OrganizationAccountAccessRole"
}

variable "trail_name" {
  type    = string
  default = "phi-org-trail"
}

variable "object_lock_days" {
  description = "Object Lock (GOVERNANCE) retention for log files. Keep it small in a lab."
  type        = number
  default     = 1
}

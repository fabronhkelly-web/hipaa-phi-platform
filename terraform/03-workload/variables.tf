variable "aws_profile" {
  description = "AWS CLI profile (SSO) for the MANAGEMENT account. Terraform assumes into the workload account from it."
  type        = string
  default     = "mgmt"
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "workload_account_id" {
  description = "From stack 01 output: workload_account_id"
  type        = string
}

variable "member_admin_role_name" {
  type    = string
  default = "OrganizationAccountAccessRole"
}

variable "name_prefix" {
  type    = string
  default = "phi"
}

variable "alert_email" {
  description = "Email that receives security alerts (you must confirm the subscription email)."
  type        = string
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention. HIPAA documentation is kept 6 years; logs are commonly kept 1 year+."
  type        = number
  default     = 365
}

variable "forensics_lock_days" {
  description = "Object Lock (GOVERNANCE) retention for incident evidence. Small in a lab."
  type        = number
  default     = 1
}

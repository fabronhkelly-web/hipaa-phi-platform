variable "name" {
  description = "Globally unique bucket name."
  type        = string
}

variable "kms_key_arn" {
  description = "Customer-managed KMS key ARN. null = SSE-S3 (AES256)."
  type        = string
  default     = null
}

variable "object_lock_days" {
  description = "Default Object Lock retention in GOVERNANCE mode. 0 disables Object Lock."
  type        = number
  default     = 0
}

variable "access_logging" {
  description = "Send S3 server access logs to access_log_bucket. (A bool, so count is known at plan time.)"
  type        = bool
  default     = false
}

variable "access_log_bucket" {
  description = "Bucket that receives S3 server access logs (used when access_logging = true)."
  type        = string
  default     = null
}

variable "expire_days" {
  description = "Delete current object versions after this many days."
  type        = number
  default     = 365
}

variable "force_destroy" {
  description = "Allow terraform destroy to delete a bucket that still has objects (lab only)."
  type        = bool
  default     = true
}

variable "extra_policy_documents" {
  description = "Extra bucket policy JSON documents merged into the TLS-only policy."
  type        = list(string)
  default     = []
}

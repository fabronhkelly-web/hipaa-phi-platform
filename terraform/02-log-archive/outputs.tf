output "org_trail_arn" {
  value = aws_cloudtrail.org.arn
}

output "trail_bucket" {
  value = module.trail_bucket.id
}

output "trail_kms_key_arn" {
  value = aws_kms_key.trail.arn
}

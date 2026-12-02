output "id" {
  value = aws_s3_bucket.this.id
}

output "arn" {
  value = aws_s3_bucket.this.arn
}

# Downstream resources (S3 notifications, CloudTrail) should wait for the
# bucket policy, so expose it as an output they can depend on.
output "policy_id" {
  value = aws_s3_bucket_policy.this.id
}

output "management_account_id" {
  value = data.aws_organizations_organization.this.master_account_id
}

output "organization_id" {
  value = data.aws_organizations_organization.this.id
}

output "log_archive_account_id" {
  value = aws_organizations_account.log_archive.id
}

output "workload_account_id" {
  value = aws_organizations_account.workload.id
}

output "scp_ids" {
  value = { for name, p in aws_organizations_policy.scp : name => p.id }
}

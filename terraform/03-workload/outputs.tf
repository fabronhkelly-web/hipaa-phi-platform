output "api_url" {
  description = "POST FHIR bundles here"
  value       = "${aws_api_gateway_stage.v1.invoke_url}/patients"
}

output "user_pool_id" {
  value = aws_cognito_user_pool.clinic.id
}

output "user_pool_client_id" {
  value = aws_cognito_user_pool_client.cli.id
}

output "raw_bucket" {
  value = module.raw.id
}

output "deid_bucket" {
  value = module.deid.id
}

output "forensics_bucket" {
  value = module.forensics.id
}

output "athena_results_bucket" {
  value = module.athena_results.id
}

output "access_logs_bucket" {
  value = module.access_logs.id
}

output "data_trail_bucket" {
  value = module.data_trail_bucket.id
}

output "config_bucket" {
  value = module.config_bucket.id
}

output "honeytoken_key" {
  value = local.honeytoken_key
}

output "athena_workgroup" {
  value = aws_athena_workgroup.analytics.name
}

output "glue_database" {
  value = aws_glue_catalog_database.deid.name
}

output "analyst_role_arn" {
  value = aws_iam_role.analyst.arn
}

output "breach_sim_role_arn" {
  value = aws_iam_role.batch_export.arn
}

output "state_machine_arn" {
  value = aws_sfn_state_machine.ir.arn
}

output "alerts_topic_arn" {
  value = aws_sns_topic.alerts.arn
}

output "guardduty_detector_id" {
  value = aws_guardduty_detector.this.id
}

output "macie_mrn_identifier_id" {
  value = aws_macie2_custom_data_identifier.mrn.id
}

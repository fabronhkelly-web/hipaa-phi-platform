###############################################################################
# Front door: Cognito -> WAF -> API Gateway (REST) -> ingest Lambda
# REST API is used (not HTTP API) because only REST APIs support AWS WAF.
###############################################################################

# --- Cognito user pool (who may call the API) -------------------------------
resource "aws_cognito_user_pool" "clinic" {
  name                     = "${local.name}-clinic-users"
  deletion_protection      = "INACTIVE"
  mfa_configuration        = "OFF" # POA&M: enforce TOTP MFA for real users
  username_attributes      = ["email"]
  auto_verified_attributes = ["email"]

  admin_create_user_config {
    allow_admin_create_user_only = true # no self sign-up
  }

  password_policy {
    minimum_length                   = 15
    require_lowercase                = true
    require_uppercase                = true
    require_numbers                  = true
    require_symbols                  = true
    temporary_password_validity_days = 1
  }

  account_recovery_setting {
    recovery_mechanism {
      name     = "admin_only"
      priority = 1
    }
  }
}

resource "aws_cognito_user_pool_client" "cli" {
  name                          = "${local.name}-ingest-client"
  user_pool_id                  = aws_cognito_user_pool.clinic.id
  generate_secret               = false
  prevent_user_existence_errors = "ENABLED"
  explicit_auth_flows           = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
  access_token_validity         = 60
  id_token_validity             = 60
  refresh_token_validity        = 1

  token_validity_units {
    access_token  = "minutes"
    id_token      = "minutes"
    refresh_token = "days"
  }
}

# --- API Gateway account-level logging role (one per region) ----------------
data "aws_iam_policy_document" "apigw_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["apigateway.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "apigw_cloudwatch" {
  name               = "${local.name}-apigw-cloudwatch"
  assume_role_policy = data.aws_iam_policy_document.apigw_assume.json
}

resource "aws_iam_role_policy_attachment" "apigw_cloudwatch" {
  role       = aws_iam_role.apigw_cloudwatch.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AmazonAPIGatewayPushToCloudWatchLogs"
}

resource "aws_api_gateway_account" "this" {
  cloudwatch_role_arn = aws_iam_role.apigw_cloudwatch.arn

  depends_on = [aws_iam_role_policy_attachment.apigw_cloudwatch]
}

resource "aws_cloudwatch_log_group" "api_access" {
  name              = "/${local.name}/apigateway/access"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.phi.arn

  depends_on = [aws_kms_key_policy.phi]
}

# --- REST API ----------------------------------------------------------------
resource "aws_api_gateway_rest_api" "phi" {
  name        = "${local.name}-fhir-api"
  description = "FHIR intake API for synthetic patient bundles"

  endpoint_configuration {
    types = ["REGIONAL"]
  }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_api_gateway_authorizer" "cognito" {
  name            = "cognito"
  rest_api_id     = aws_api_gateway_rest_api.phi.id
  type            = "COGNITO_USER_POOLS"
  provider_arns   = [aws_cognito_user_pool.clinic.arn]
  identity_source = "method.request.header.Authorization"
}

resource "aws_api_gateway_resource" "patients" {
  rest_api_id = aws_api_gateway_rest_api.phi.id
  parent_id   = aws_api_gateway_rest_api.phi.root_resource_id
  path_part   = "patients"
}

resource "aws_api_gateway_request_validator" "body" {
  name                  = "validate-body"
  rest_api_id           = aws_api_gateway_rest_api.phi.id
  validate_request_body = true
}

resource "aws_api_gateway_model" "bundle" {
  rest_api_id  = aws_api_gateway_rest_api.phi.id
  name         = "FhirBundle"
  content_type = "application/json"

  schema = jsonencode({
    "$schema" = "http://json-schema.org/draft-04/schema#"
    title     = "FhirBundle"
    type      = "object"
    required  = ["resourceType", "entry"]
    properties = {
      resourceType = { type = "string", enum = ["Bundle"] }
      entry        = { type = "array", minItems = 1, maxItems = 50 }
    }
  })
}

resource "aws_api_gateway_method" "post_patients" {
  rest_api_id          = aws_api_gateway_rest_api.phi.id
  resource_id          = aws_api_gateway_resource.patients.id
  http_method          = "POST"
  authorization        = "COGNITO_USER_POOLS"
  authorizer_id        = aws_api_gateway_authorizer.cognito.id
  request_validator_id = aws_api_gateway_request_validator.body.id

  request_models = {
    "application/json" = aws_api_gateway_model.bundle.name
  }
}

resource "aws_api_gateway_integration" "post_patients" {
  rest_api_id             = aws_api_gateway_rest_api.phi.id
  resource_id             = aws_api_gateway_resource.patients.id
  http_method             = aws_api_gateway_method.post_patients.http_method
  type                    = "AWS_PROXY"
  integration_http_method = "POST"
  uri                     = aws_lambda_function.ingest.invoke_arn
}

resource "aws_lambda_permission" "apigw_invoke_ingest" {
  statement_id  = "AllowApiGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.ingest.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_api_gateway_rest_api.phi.execution_arn}/*/POST/patients"
}

resource "aws_api_gateway_deployment" "this" {
  rest_api_id = aws_api_gateway_rest_api.phi.id

  # Redeploy whenever the API definition changes.
  triggers = {
    redeploy = sha1(jsonencode([
      aws_api_gateway_resource.patients.id,
      aws_api_gateway_method.post_patients.id,
      aws_api_gateway_integration.post_patients.id,
      aws_api_gateway_model.bundle.schema,
      aws_api_gateway_authorizer.cognito.id,
    ]))
  }

  lifecycle {
    create_before_destroy = true
  }

  depends_on = [aws_api_gateway_integration.post_patients]
}

resource "aws_api_gateway_stage" "v1" {
  #checkov:skip=CKV_AWS_120:Caching is off on purpose - PHI responses must not be cached
  #checkov:skip=CKV2_AWS_51:Client certificates are for backend auth; backend is Lambda proxy
  #checkov:skip=CKV2_AWS_77:AWSManagedRulesKnownBadInputsRuleSet (Log4j) is rule priority 2 on the associated web ACL
  rest_api_id          = aws_api_gateway_rest_api.phi.id
  deployment_id        = aws_api_gateway_deployment.this.id
  stage_name           = "v1"
  xray_tracing_enabled = true

  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.api_access.arn
    # No request bodies here - access logs must never contain PHI.
    format = jsonencode({
      requestId      = "$context.requestId"
      ip             = "$context.identity.sourceIp"
      caller         = "$context.authorizer.claims.sub"
      requestTime    = "$context.requestTime"
      httpMethod     = "$context.httpMethod"
      resourcePath   = "$context.resourcePath"
      status         = "$context.status"
      responseLength = "$context.responseLength"
      wafStatus      = "$context.waf.status"
    })
  }

  depends_on = [aws_api_gateway_account.this]
}

resource "aws_api_gateway_method_settings" "all" {
  #checkov:skip=CKV_AWS_225:Caching is off on purpose - PHI responses must not be cached
  rest_api_id = aws_api_gateway_rest_api.phi.id
  stage_name  = aws_api_gateway_stage.v1.stage_name
  method_path = "*/*"

  settings {
    metrics_enabled        = true
    logging_level          = "ERROR"
    data_trace_enabled     = false # full request logging would write PHI to logs
    throttling_rate_limit  = 10
    throttling_burst_limit = 20
  }
}

# --- AWS WAF ----------------------------------------------------------------
resource "aws_wafv2_web_acl" "api" {
  name        = "${local.name}-api-waf"
  description = "Protects the FHIR intake API"
  scope       = "REGIONAL"

  default_action {
    allow {}
  }

  rule {
    name     = "AWSManagedRulesCommonRuleSet"
    priority = 1

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        vendor_name = "AWS"
        name        = "AWSManagedRulesCommonRuleSet"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "common-rule-set"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesKnownBadInputsRuleSet"
    priority = 2

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        vendor_name = "AWS"
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "known-bad-inputs"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "RateLimitPerIP"
    priority = 3

    action {
      block {}
    }

    statement {
      rate_based_statement {
        limit              = 100
        aggregate_key_type = "IP"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "rate-limit"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${local.name}-api-waf"
    sampled_requests_enabled   = true
  }
}

resource "aws_wafv2_web_acl_association" "api" {
  resource_arn = aws_api_gateway_stage.v1.arn
  web_acl_arn  = aws_wafv2_web_acl.api.arn
}

# WAF log group names MUST start with "aws-waf-logs-".
resource "aws_cloudwatch_log_group" "waf" {
  name              = "aws-waf-logs-${local.name}-api"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.phi.arn

  depends_on = [aws_kms_key_policy.phi]
}

resource "aws_wafv2_web_acl_logging_configuration" "api" {
  resource_arn            = aws_wafv2_web_acl.api.arn
  log_destination_configs = [aws_cloudwatch_log_group.waf.arn]

  # Never write bearer tokens to logs.
  redacted_fields {
    single_header {
      name = "authorization"
    }
  }
}

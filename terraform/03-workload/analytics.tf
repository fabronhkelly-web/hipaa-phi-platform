###############################################################################
# Analytics on DE-IDENTIFIED data only: Glue table + Athena workgroup +
# an analyst role that is explicitly blocked from raw PHI.
###############################################################################

resource "aws_glue_catalog_database" "deid" {
  name        = "${local.name}_deid"
  description = "De-identified (HIPAA Safe Harbor) patient data"
}

resource "aws_glue_catalog_table" "patients" {
  name          = "patients"
  database_name = aws_glue_catalog_database.deid.name
  table_type    = "EXTERNAL_TABLE"

  parameters = {
    EXTERNAL       = "TRUE"
    classification = "json"
  }

  storage_descriptor {
    location      = "s3://${module.deid.id}/patients/"
    input_format  = "org.apache.hadoop.mapred.TextInputFormat"
    output_format = "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"

    ser_de_info {
      serialization_library = "org.openx.data.jsonserde.JsonSerDe"
      parameters = {
        "ignore.malformed.json" = "true"
      }
    }

    columns {
      name = "deid_id"
      type = "string"
    }
    columns {
      name = "gender"
      type = "string"
    }
    columns {
      name = "birth_year"
      type = "int"
    }
    columns {
      name = "age_group"
      type = "string"
    }
    columns {
      name = "state"
      type = "string"
    }
    columns {
      name = "zip3"
      type = "string"
    }
    columns {
      name = "marital_status"
      type = "string"
    }
    columns {
      name = "conditions"
      type = "array<struct<code:string,display:string,onset_year:int>>"
    }
    columns {
      name = "deidentified_on"
      type = "string"
    }
    columns {
      name = "method"
      type = "string"
    }
  }
}

resource "aws_athena_workgroup" "analytics" {
  name          = "${local.name}-analytics"
  force_destroy = true

  configuration {
    enforce_workgroup_configuration    = true
    publish_cloudwatch_metrics_enabled = true
    bytes_scanned_cutoff_per_query     = 1073741824 # 1 GB guardrail on cost

    result_configuration {
      output_location = "s3://${module.athena_results.id}/results/"

      encryption_configuration {
        encryption_option = "SSE_KMS"
        kms_key_arn       = aws_kms_key.analytics.arn
      }
    }
  }
}

resource "aws_athena_named_query" "conditions_by_state" {
  name      = "conditions-by-state-and-age"
  workgroup = aws_athena_workgroup.analytics.id
  database  = aws_glue_catalog_database.deid.name
  query     = <<-SQL
    SELECT p.state, p.age_group, c.display AS condition, COUNT(*) AS patients
    FROM patients p
    CROSS JOIN UNNEST(p.conditions) AS t(c)
    GROUP BY p.state, p.age_group, c.display
    ORDER BY patients DESC
    LIMIT 25;
  SQL
}

resource "aws_athena_named_query" "prove_no_identifiers" {
  name      = "prove-no-direct-identifiers"
  workgroup = aws_athena_workgroup.analytics.id
  database  = aws_glue_catalog_database.deid.name
  query     = <<-SQL
    SELECT * FROM patients LIMIT 10;
  SQL
}

# --- Analyst role -----------------------------------------------------------
data "aws_iam_policy_document" "same_account_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.current.partition}:iam::${local.account_id}:root"]
    }
  }
}

resource "aws_iam_role" "analyst" {
  name                 = "${local.name}-analyst"
  description          = "Data analyst: de-identified data only"
  assume_role_policy   = data.aws_iam_policy_document.same_account_assume.json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "analyst" {
  statement {
    sid = "Athena"
    actions = [
      "athena:StartQueryExecution",
      "athena:GetQueryExecution",
      "athena:GetQueryResults",
      "athena:StopQueryExecution",
      "athena:GetWorkGroup",
      "athena:ListNamedQueries",
      "athena:GetNamedQuery",
      "athena:BatchGetNamedQuery",
    ]
    resources = [aws_athena_workgroup.analytics.arn]
  }

  statement {
    sid     = "GlueCatalogRead"
    actions = ["glue:GetDatabase", "glue:GetDatabases", "glue:GetTable", "glue:GetTables", "glue:GetPartitions"]
    resources = [
      "arn:${data.aws_partition.current.partition}:glue:${local.region}:${local.account_id}:catalog",
      "arn:${data.aws_partition.current.partition}:glue:${local.region}:${local.account_id}:database/${aws_glue_catalog_database.deid.name}",
      "arn:${data.aws_partition.current.partition}:glue:${local.region}:${local.account_id}:table/${aws_glue_catalog_database.deid.name}/*",
    ]
  }

  statement {
    sid       = "ReadDeidData"
    actions   = ["s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation"]
    resources = [module.deid.arn, "${module.deid.arn}/*"]
  }

  statement {
    sid       = "AthenaResults"
    actions   = ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "s3:GetBucketLocation", "s3:AbortMultipartUpload"]
    resources = [module.athena_results.arn, "${module.athena_results.arn}/*"]
  }

  statement {
    sid       = "AnalyticsKey"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.analytics.arn]
  }

  # Explicit denies always win, even if someone later attaches a broad policy.
  statement {
    sid       = "NeverRawPhi"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [module.raw.arn, "${module.raw.arn}/*", module.forensics.arn, "${module.forensics.arn}/*"]
  }

  statement {
    sid       = "NeverPhiKey"
    effect    = "Deny"
    actions   = ["kms:*"]
    resources = [aws_kms_key.phi.arn]
  }
}

# Customer-managed (not inline) so Config iam-no-inline-policy-check passes.
resource "aws_iam_policy" "analyst" {
  name   = "${local.name}-analyst"
  policy = data.aws_iam_policy_document.analyst.json
}

resource "aws_iam_role_policy_attachment" "analyst" {
  role       = aws_iam_role.analyst.name
  policy_arn = aws_iam_policy.analyst.arn
}

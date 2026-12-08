# AWS for the intake pipeline: ECR for the service image, S3 for feed snapshots and installer artifacts, the feed-poller
# Lambda with least-privilege IAM, and an EC2 host for the service and the sandbox runner. Validated in CI, never applied
# from this repository.

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.60" }
  }
}

provider "aws" {
  region = var.region
}

locals {
  name = "pca-${var.env}"
  tags = { project = "patch-catalog-agents", env = var.env }
}

resource "aws_ecr_repository" "service" {
  name                 = "${local.name}-service"
  image_tag_mutability = "IMMUTABLE"
  image_scanning_configuration {
    scan_on_push = true
  }
  tags = local.tags
}

resource "aws_s3_bucket" "artifacts" {
  bucket = "${local.name}-artifacts"
  tags   = local.tags
}

resource "aws_s3_bucket_public_access_block" "artifacts" {
  bucket                  = aws_s3_bucket.artifacts.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  versioning_configuration {
    status = "Enabled"
  }
}

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "poller" {
  name               = "${local.name}-feed-poller"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = local.tags
}

data "aws_iam_policy_document" "poller" {
  statement {
    sid       = "ReadFeedSnapshotsOnly"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.artifacts.arn}/feeds/*"]
  }
  statement {
    sid       = "ReadIngestKey"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [var.ingest_key_secret_arn]
  }
  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["arn:aws:logs:*:*:log-group:/aws/lambda/${local.name}-feed-poller:*"]
  }
}

resource "aws_iam_role_policy" "poller" {
  role   = aws_iam_role.poller.id
  policy = data.aws_iam_policy_document.poller.json
}

resource "aws_lambda_function" "poller" {
  function_name = "${local.name}-feed-poller"
  role          = aws_iam_role.poller.arn
  runtime       = "python3.12"
  handler       = "pca.aws.feed_poller.handler"
  filename      = var.poller_zip
  timeout       = 300
  environment {
    variables = {
      PCA_API_URL = var.api_url
    }
  }
  tags = local.tags
}

resource "aws_lambda_permission" "s3" {
  statement_id  = "AllowS3Invoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.poller.function_name
  principal     = "s3.amazonaws.com"
  source_arn    = aws_s3_bucket.artifacts.arn
}

resource "aws_s3_bucket_notification" "feeds" {
  bucket = aws_s3_bucket.artifacts.id
  lambda_function {
    lambda_function_arn = aws_lambda_function.poller.arn
    events              = ["s3:ObjectCreated:*"]
    filter_prefix       = "feeds/"
  }
  depends_on = [aws_lambda_permission.s3]
}

resource "aws_security_group" "service" {
  name   = "${local.name}-service"
  vpc_id = var.vpc_id
  ingress {
    from_port   = 8000
    to_port     = 8000
    protocol    = "tcp"
    cidr_blocks = var.internal_cidrs
    description = "Intake API, internal callers only"
  }
  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
    description = "Vendor downloads and the model API"
  }
  tags = local.tags
}

resource "aws_instance" "service" {
  ami                         = var.ami_id
  instance_type               = var.instance_type
  subnet_id                   = var.private_subnet_id
  vpc_security_group_ids      = [aws_security_group.service.id]
  associate_public_ip_address = false
  metadata_options {
    http_tokens = "required"
  }
  root_block_device {
    encrypted = true
  }
  tags = merge(local.tags, { Name = "${local.name}-service" })
}

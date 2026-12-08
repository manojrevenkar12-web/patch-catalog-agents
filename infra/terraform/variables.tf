variable "env" {
  type    = string
  default = "staging"
}

variable "region" {
  type    = string
  default = "eu-west-1"
}

variable "vpc_id" {
  type = string
}

variable "private_subnet_id" {
  type = string
}

variable "internal_cidrs" {
  type    = list(string)
  default = ["10.0.0.0/8"]
}

variable "ami_id" {
  type = string
}

variable "instance_type" {
  type    = string
  default = "t3.large"
}

variable "api_url" {
  type = string
}

variable "ingest_key_secret_arn" {
  type = string
}

variable "poller_zip" {
  type        = string
  description = "Build artifact of src/pca with its dependencies"
}

variable "region" {
  # The org SCP (AdvancedModeRegionRestrictionSecurityControlPolicy) only allows global services in
  # us-east-1, so workloads go to us-east-2. Cost: root console sign-ins land in us-east-1 and won't
  # reach the root-login rule here.
  description = "Region to deploy into."
  type        = string
  default     = "us-east-2"
}

variable "project" {
  description = "Name prefix for every resource (trail, Lambda, log group)."
  type        = string
  default     = "auto-remediation"
}

variable "alert_email" {
  description = "Where SNS alerts and budget notifications go. Set in terraform.tfvars."
  type        = string
}

variable "budget_usd" {
  description = "Monthly cost budget in USD."
  type        = number
  default     = 10
}

variable "admin_ports" {
  description = "Comma-separated ports the Lambda treats as admin ports."
  type        = string
  default     = "22,3389"
}

variable "ioc_layer_zip" {
  description = "Path to the IOC-Inquest layer zip (Phase 7). Empty = no layer."
  type        = string
  default     = ""
}

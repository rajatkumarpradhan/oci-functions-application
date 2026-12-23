terraform {
  required_version = ">= 1.9.0"
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = ">= 6.0.0"
    }
  }
}

provider "oci" {
  tenancy_ocid = var.tenancy_ocid
  region       = var.region
}

variable "tenancy_ocid" {
  description = "Tenancy OCID. Only needed for a real plan or apply."
  type        = string
}

variable "region" {
  description = "Region identifier, for example ap-mumbai-1."
  type        = string
}

variable "compartment_id" {
  description = "Compartment for the application and its functions."
  type        = string
}

variable "application_name" {
  description = "Application display name."
  type        = string
  default     = "orders-functions"
}

variable "subnet_ids" {
  description = "Subnets the functions run in. At least one is required."
  type        = list(string)

  validation {
    condition     = length(var.subnet_ids) > 0
    error_message = "the application needs at least one subnet."
  }
}

variable "functions" {
  description = "Functions to create. Memory is 128..1024 MB and timeout 30..300 seconds."
  type = list(object({
    name                    = string
    image                   = string
    memory_mbs              = number
    timeout_seconds         = number
    concurrency             = number
    provisioned_concurrency = number
    config                  = map(string)
  }))
  default = [
    {
      name                    = "create-order"
      image                   = "ap-mumbai-1.ocir.io/example/fn-create@sha256:1111111111111111111111111111111111111111111111111111111111111111"
      memory_mbs              = 256
      timeout_seconds         = 60
      concurrency             = 5
      provisioned_concurrency = 2
      config                  = { LOG_LEVEL = "info" }
    },
  ]

  validation {
    condition     = length(var.functions) > 0
    error_message = "at least one function is required."
  }

  validation {
    condition     = alltrue([for fn in var.functions : fn.memory_mbs >= 128 && fn.memory_mbs <= 1024])
    error_message = "memory_mbs must be between 128 and 1024."
  }

  validation {
    condition     = alltrue([for fn in var.functions : fn.timeout_seconds >= 30 && fn.timeout_seconds <= 300])
    error_message = "timeout_seconds must be between 30 and 300."
  }

  validation {
    condition     = alltrue([for fn in var.functions : can(regex("@sha256:[0-9a-f]{64}$", fn.image))])
    error_message = "every image must be pinned by digest, not by tag."
  }

  validation {
    condition     = length(distinct([for fn in var.functions : fn.name])) == length(var.functions)
    error_message = "function names must be unique."
  }
}

resource "oci_functions_application" "this" {
  compartment_id = var.compartment_id
  display_name   = var.application_name
  subnet_ids     = var.subnet_ids

  freeform_tags = {
    managed_by = "fnconfig"
  }
}

# One function per entry. The application id comes from the resource above, so
# a function can never land in another application by accident.
resource "oci_functions_function" "this" {
  for_each = { for fn in var.functions : fn.name => fn }

  application_id     = oci_functions_application.this.id
  display_name       = each.value.name
  memory_in_mbs      = tostring(each.value.memory_mbs)
  timeout_in_seconds = each.value.timeout_seconds
  config             = each.value.config

  source_details {
    source_type = "CONTAINER_IMAGE"
    image       = each.value.image
  }

  provisioned_concurrency_config {
    strategy = "CONSTANT"
    count    = each.value.provisioned_concurrency
  }
}

output "application_id" {
  description = "OCID of the Functions application."
  value       = oci_functions_application.this.id
}

output "function_names" {
  description = "Names of the functions this plan creates."
  value       = [for fn in oci_functions_function.this : fn.display_name]
}

output "function_count" {
  description = "How many functions the plan creates."
  value       = length(var.functions)
}

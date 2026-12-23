# The provider is mocked, so the tests plan the application and its functions
# without credentials or a real tenancy.
mock_provider "oci" {}

variables {
  tenancy_ocid   = "ocid1.tenancy.oc1..aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  region         = "ap-mumbai-1"
  compartment_id = "ocid1.compartment.oc1..aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  subnet_ids     = ["ocid1.subnet.oc1.ap-mumbai-1.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
}

run "plans_one_pinned_function" {
  command = plan

  assert {
    condition     = output.function_count == 1
    error_message = "the default plan should create one function."
  }

  assert {
    condition     = contains(output.function_names, "create-order")
    error_message = "the planned function should carry its name."
  }
}

run "accepts_a_second_function" {
  command = plan

  variables {
    functions = [
      {
        name                    = "create-order"
        image                   = "registry.example/fn@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        memory_mbs              = 256
        timeout_seconds         = 60
        concurrency             = 5
        provisioned_concurrency = 2
        config                  = {}
      },
      {
        name                    = "ship-order"
        image                   = "registry.example/fn2@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        memory_mbs              = 128
        timeout_seconds         = 30
        concurrency             = 2
        provisioned_concurrency = 0
        config                  = {}
      },
    ]
  }

  assert {
    condition     = output.function_count == 2
    error_message = "two functions should be planned."
  }
}

run "rejects_an_unpinned_image" {
  command = plan

  variables {
    functions = [{
      name                    = "tagged"
      image                   = "registry.example/fn:latest"
      memory_mbs              = 256
      timeout_seconds         = 60
      concurrency             = 1
      provisioned_concurrency = 0
      config                  = {}
    }]
  }

  expect_failures = [var.functions]
}

run "rejects_memory_over_the_limit" {
  command = plan

  variables {
    functions = [{
      name                    = "big"
      image                   = "registry.example/fn@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      memory_mbs              = 2048
      timeout_seconds         = 60
      concurrency             = 1
      provisioned_concurrency = 0
      config                  = {}
    }]
  }

  expect_failures = [var.functions]
}

run "rejects_an_empty_subnet_list" {
  command = plan

  variables {
    subnet_ids = []
  }

  expect_failures = [var.subnet_ids]
}

# oci-functions-application

Audit an OCI Functions application before it takes traffic. The audit reads an
application inventory as JSON and reports the settings the service would
reject, the ones that put a secret in plain configuration, and the ones that
make every burst pay a cold start.

```
checkout-functions: 3 functions, 10 findings high=6 medium=3 low=1
  [high] FNC001 checkout: 2048 MB is outside 128..1024 MB
  [high] FNC002 checkout: 900s timeout is outside 30..300s
  [high] FNC003 checkout: the image is not pinned by digest, so a redeploy can change the code
  [high] FNC004 checkout config DB_PASSWORD: configuration is readable by anyone who can inspect the function; keep secrets in Vault
  [high] FNC004 receipt config STRIPE_TOKEN: configuration is readable by anyone who can inspect the function; keep secrets in Vault
  [high] FNC011 checkout-functions: the application has no subnet, so no function can run
  [medium] FNC005 checkout: a large, slow function with no provisioned concurrency pays a cold start on every burst
  [medium] FNC005 report: a large, slow function with no provisioned concurrency pays a cold start on every burst
  [medium] FNC006 checkout: concurrency 120 is outside 1..50
  [low] FNC009 receipt: provisioned concurrency on a function under 256 MB is usually the wrong lever
```

The clean sample, `samples/app-clean.json`, reports no findings and exits 0.
The broken one above reports ten findings and exits 2 with `--fail-on high`.

## The rules

| code | severity | what it catches |
| --- | --- | --- |
| FNC001 | high | memory outside 128..1024 MB |
| FNC002 | high | timeout outside 30..300 seconds |
| FNC003 | high | an image pinned by tag instead of digest, so a redeploy can change the code |
| FNC004 | high | a config key that looks like a secret (password, token, secret, private key) |
| FNC005 | medium | a large, slow function with no provisioned concurrency, so every burst pays a cold start |
| FNC006 | medium | concurrency outside 1..50 |
| FNC008 | medium | an application with no functions |
| FNC009 | low | provisioned concurrency on a function under 256 MB |
| FNC011 | high | an application with no subnet, so no function can run |

FNC004 is the finding worth acting on first: function configuration is visible
to anyone who can inspect the function, so a `DB_PASSWORD` in `config` is a
password in a dashboard. The audit names the key and points at Vault.

## Quick start

```bash
git clone https://github.com/rajatkumarpradhan/oci-functions-application
cd oci-functions-application

python3 -m fnconfig.cli samples/app-clean.json
python3 -m fnconfig.cli samples/app-broken.json --fail-on high --json
```

Exit codes: `0` audited, `1` the inventory could not be read, `2` findings at
the chosen severity or worse.

## Inventory format

```json
{
  "name": "orders-functions",
  "subnet_ids": ["ocid1.subnet.oc1.ap-mumbai-1.example"],
  "functions": [
    {"name": "create-order", "image": "registry.example/fn@sha256:...",
      "memory_mbs": 256, "timeout_seconds": 60, "concurrency": 5,
      "provisioned_concurrency": 2, "config": {"LOG_LEVEL": "info"}}
  ]
}
```

`timeout_seconds` defaults to 30, `concurrency` to 1 and
`provisioned_concurrency` to 0. The loader rejects a missing application name,
a function without an image, a fractional memory value, a duplicate function
name and a non-list subnet field, with a message naming the function.

## Terraform

`terraform/` creates the application and one function per entry, with the
application id taken from the resource above so a function cannot land in
another application by accident. The variables reject an unpinned image, memory
outside 128..1024 MB, a timeout outside 30..300 seconds, duplicate function
names and an empty subnet list. Provisioned concurrency is set through the
`provisioned_concurrency_config` block.

```bash
cd terraform
terraform init -backend=false
terraform validate
terraform test     # five mocked runs, three of them expected validation failures
```

## Tests

```
python3 -m unittest discover -s tests -t . -v    # 32 tests
terraform test                                   # 5 runs, 5 assertions, 3 expected failures
```

The tests cover the loader rejections, every rule including the secret key
matching and the cold start combination, the worst first ordering, the CLI exit
codes and the JSON output.

## Deployment status

**Not deployed.** No application, function or tenancy is involved: the tests and
CI run offline, the Terraform tests plan against a mocked provider, and the two
sample inventories are written examples rather than exports. The audit reads
what is in the file: it does not inspect images, Vault, the container registry
or whether a function is actually invoked, and it cannot tell whether a
`config` value is a real secret or a harmless string that happens to be named
like one.

## Limits

- One application per file; there is no cross-application or per-route view.
- Image digests are checked for shape, not against a registry.
- Concurrency and memory are checked against service limits, not against
  measured load.

MIT licensed.

# Terraform provider for cert-herder

Manages [cert-herder](https://github.com/bab3l/cert-herder), which issues, renews and delivers TLS certificates.

```terraform
terraform {
  required_providers {
    certherder = {
      source  = "bab3l/certherder"
      version = "~> 0.1"
    }
  }
}

provider "certherder" {
  url = "https://certs.example.com" # and the environment variable CERT_HERDER_API_KEY
}

resource "certherder_issuer" "internal" {
  name    = "internal"
  builtin = {}
}

resource "certherder_authority" "internal" {
  issuer_id   = certherder_issuer.internal.id
  method      = "generate"
  common_name = "Example Issuing CA"
  activate    = true
}

resource "certherder_certificate" "www" {
  name      = "www"
  issuer_id = certherder_authority.internal.issuer_id
  domains   = ["www.example.internal"]
}
```

The [documentation](docs/index.md) describes each resource, with examples. The
[guide to the internal CA](docs/guides/internal-ca.md) covers rotation and offline roots.

| Provider | cert-herder | Terraform |
| --- | --- | --- |
| 0.1 | 0.3 | 1.11 or later |

An older server is refused. A newer one gives a warning, because the provider was not tested with it.

**API key:** it belongs to one tenant. With a key of another tenant, all objects look deleted, and Terraform plans to
create them again.

**Secrets:** passwords, tokens and private keys are never in the plan or the state. You pass them in write-only
arguments, whose names end in `_wo`, each with a version that you change to send the secret again. Private keys of
certificates are read with an ephemeral resource.

To work on the provider, see [CONTRIBUTING.md](CONTRIBUTING.md). The licence is the
[Mozilla Public License 2.0](LICENSE).

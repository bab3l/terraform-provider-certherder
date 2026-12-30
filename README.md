# Terraform provider for cert-herder

Manages [cert-herder](https://github.com/bab3l/cert-herder), which issues, renews and delivers TLS certificates.

**Status:** public since 2026-12-30 and before 1.0.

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

  lifecycle {
    postcondition { # without this, a failed first order is only a warning
      condition     = self.version_id != null
      error_message = "The certificate was not issued. Apply again to order it again."
    }
  }
}
```

[Getting started](docs/guides/getting-started.md) goes from an empty server to a certificate in Vault. The
[documentation](docs/index.md) describes each resource, with examples. The
[guide to the internal CA](docs/guides/internal-ca.md) covers rotation and offline roots.

## Support and compatibility

| Provider | cert-herder | Terraform |
| --- | --- | --- |
| 0.1.2 | 0.3 and 0.4 | 1.11 or later |
| 0.1.0, 0.1.1 | 0.3; 0.4 works, with a warning | 1.11 or later |

An older server is refused. A newer one gives a warning, because the provider was not tested with it. Upgrade the
server first, then the provider. The provider is in the Terraform Registry, not yet in the OpenTofu registry.

There is one maintainer. Only the latest release gets fixes. Report problems as
[issues](https://github.com/bab3l/terraform-provider-certherder/issues/new/choose), and vulnerabilities
[privately](SECURITY.md).

**API key:** it belongs to one tenant. With a key of another tenant, all objects look deleted, and Terraform plans to
create them again.

**Secrets:** passwords, tokens and private keys are never in the plan or the state. You pass them in write-only
arguments, whose names end in `_wo`, each with a version that you change to send the secret again. Private keys of
certificates are read with an ephemeral resource.

## A failed first order is only a warning

If the CA does not issue a new certificate, `terraform apply` **succeeds with a warning**, and `version_id`,
`certificate_pem` and the like are null. With an error, Terraform would replace the certificate at the next apply; so it
stays, and the next apply orders again. If anything depends on the certificate, add the `postcondition` from the example
above. It fails the apply, and the certificate still stays.

## Interrupting Terraform

After Ctrl-C, the provider finishes what it is creating, so wait for Terraform to end. **Pressing Ctrl-C twice** kills
it, and what was being created can then exist in cert-herder without Terraform knowing it. For most objects the next
apply then says that the name exists, and you can import them. Names of API keys are not unique, so nothing tells you
about a key left that way. Look for keys that Terraform does not know, and delete them:

```sh
curl -s -H "X-API-Key: $CERT_HERDER_API_KEY" "$CERT_HERDER_URL/api/v1/credentials?name=web"
terraform state show certherder_credential.web # the id that belongs to Terraform
curl -X DELETE -H "X-API-Key: $CERT_HERDER_API_KEY" "$CERT_HERDER_URL/api/v1/credentials/ID"
```

## Verifying a release

Terraform checks the signature of what it installs from the registry by itself. For an archive that you download
from the [releases](https://github.com/bab3l/terraform-provider-certherder/releases), releases after 0.1.1 also
have a signed statement of which workflow built it, from which commit (a
[GitHub artifact attestation](https://docs.github.com/en/actions/concepts/security/artifact-attestations)).
With the [GitHub CLI](https://cli.github.com/) 2.49 or later, signed in:

```sh
version=0.1.2
gh attestation verify "terraform-provider-certherder_${version}_linux_amd64.zip" \
  --repo bab3l/terraform-provider-certherder --source-ref "refs/tags/v${version}" \
  --signer-workflow bab3l/terraform-provider-certherder/.github/workflows/release.yml
```

To get the list of what is in the programs (SBOM, SPDX), add
`--predicate-type https://spdx.dev/Document/v2.3 --format json --jq '.[0].verificationResult.statement.predicate'`.
The release also has `SHA256SUMS`, signed with the GPG key that the registry names:

```sh
gpg --verify "terraform-provider-certherder_${version}_SHA256SUMS.sig" "terraform-provider-certherder_${version}_SHA256SUMS"
sha256sum --check --ignore-missing "terraform-provider-certherder_${version}_SHA256SUMS"
```

## Development

To work on the provider, see [CONTRIBUTING.md](CONTRIBUTING.md). The licence is the
[Mozilla Public License 2.0](LICENSE).

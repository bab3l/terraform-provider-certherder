# Changelog

This project follows [Semantic Versioning](https://semver.org). Before 1.0, a minor version can have breaking changes,
which are listed first.

## [0.1.2] - 2026-12-30

- Tested with cert-herder 0.4, so there is no warning about an untested server any more. 0.3 still works.
- A guide that goes from an empty server to a certificate in Vault.
- Release archives have signed statements (attestations) of their build and contents: see the README.

## [0.1.1] - 2026-12-30

- Security: newer versions of `golang.org/x/net`, `golang.org/x/text` and `google.golang.org/grpc`, which fix 11 known
  vulnerabilities in code that the provider can reach.

## [0.1.0] - 2026-12-29

The first version, for cert-herder 0.3 and Terraform 1.11 or later.

- Resources and data sources for consumers, API keys, profiles, issuers, the CAs of `builtin` issuers, DNS zones,
  destinations and certificates.
- Data sources for trust bundles and the server's version.
- The ephemeral resource `certherder_certificate_private_key`.
- A server's failures and interruptions of Terraform lose no object: creations run on, and orders are taken up again.
- If the first order of a `certherder_certificate` fails, the apply ends with a warning and succeeds, because an error
  would make Terraform replace the certificate. Add a `postcondition` if something depends on the certificate.
- Secrets are write-only arguments. They are in no plan and no state.

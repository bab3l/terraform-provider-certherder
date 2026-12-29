# Changelog

This project follows [Semantic Versioning](https://semver.org). Before 1.0, a minor version can have breaking changes,
which are listed first.

## [0.1.0] - not released yet

The first version, for cert-herder 0.3 and Terraform 1.11 or later.

- Resources and data sources for consumers, API keys, profiles, issuers, the CAs of `builtin` issuers, DNS zones,
  destinations and certificates.
- Data sources for trust bundles and the server's version.
- The ephemeral resource `certherder_certificate_private_key`.
- A server's failures and interruptions of Terraform lose no object: creations run on, and orders are taken up again.
- Secrets are write-only arguments. They are in no plan and no state.

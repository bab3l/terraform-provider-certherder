# Security policy

## Reporting a vulnerability

Please do not open a public issue, pull request or discussion for a security problem.

Report it privately: [open a security advisory](https://github.com/bab3l/terraform-provider-certherder/security/advisories/new)
(the **Security** tab, **Report a vulnerability**). Only the maintainer sees it.

Include the version, how you run it, what an attacker needs and gets, and steps to reproduce. Never send
real private keys, tokens or passwords: replace them with test values.

The provider has one maintainer. Expect an answer within 7 days. A fix is released as soon as it is ready,
with an advisory that credits you, unless you prefer not to be named. Please keep the problem private until
then, and tell us if you plan to publish on a certain date.

## Supported versions

Only the latest release gets security fixes.

## What is in scope

The provider and its release files: for example, secrets or private keys that reach state, plan files or
logs, or a problem with the signing of releases. Report problems of the server at
[cert-herder](https://github.com/bab3l/cert-herder/security/advisories/new).

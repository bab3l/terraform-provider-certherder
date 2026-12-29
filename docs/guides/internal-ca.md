---
page_title: "Internal CA: rotation and offline roots"
description: |-
  How to replace a CA without breaking what trusts it, and how to use a root that is not in cert-herder.
---

# Internal CA

An issuer of the type `builtin` has one or more CAs, of which one signs. Each is a `certherder_authority`.

## Replacing a CA

Do not change the existing resource: most changes would replace the CA at once, and programs would get certificates
from a CA that they do not trust yet. Add a second one instead, in three steps.

First add it without `activate`. It is `ready`, which means that it is in the trust bundle but signs nothing.

```terraform
resource "certherder_issuer" "internal" {
  name    = "internal"
  builtin = {}
}

resource "certherder_authority" "ca_2027" {
  issuer_id   = certherder_issuer.internal.id
  method      = "generate"
  common_name = "Example Issuing CA 2027"
  activate    = true
}

resource "certherder_authority" "ca_2029" {
  issuer_id   = certherder_issuer.internal.id
  method      = "generate"
  common_name = "Example Issuing CA 2029"
}

data "certherder_trust_bundle" "internal" {
  issuer_id  = certherder_issuer.internal.id
  depends_on = [certherder_authority.ca_2029]
}
```

Then wait until everything has the new trust bundle, and set `activate = true` on the new CA. cert-herder retires the
old one. Leave `activate = true` on it too: Terraform does not take the retirement for a change to undo.

When the last certificate of the old CA has expired, remove its resource. Before that, the server refuses to delete it.
It also refuses if that would delete the only copy of a root's key: export the key in cert-herder first, or if you do
not need it any more, set `force_destroy = true` on the old CA and apply once before you remove it.

If the new CA has `same_root_as = certherder_authority.ca_2027.id`, programs trust it already, and you can activate it
at once. When you remove the old CA, remove this argument too. It only matters when a CA is made, so the new CA stays.

### Two CAs in one apply

If one apply activates two CAs of an issuer, for example in a new installation, it is chance which one signs in the end.
Make the newer one depend on the older:

```text
resource "certherder_authority" "ca_2029" {
  # ...
  activate   = true
  depends_on = [certherder_authority.ca_2027]
}
```

### A stolen key

If someone revokes a CA in cert-herder, Terraform warns at every refresh, and `revoked_at` says when it was. A revoked
CA signs nothing, so add a new one with `activate = true`, and remove the revoked one.

## A root that stays offline

With the method `csr`, cert-herder makes the CA's key and a request for its certificate.

```terraform
resource "certherder_authority" "from_offline_root" {
  issuer_id   = certherder_issuer.internal.id
  method      = "csr"
  common_name = "Example Issuing CA"
  activate    = true
}

output "csr" {
  value = certherder_authority.from_offline_root.csr_pem
}
```

Apply it, and sign the request with the root. The certificate must be for a CA with the constraint `pathlen:0`. Then
add the signed certificate, followed by the root's own, and apply again. The CA stays the same object, and is activated
in this apply.

```text
  signed_certificate_pem = file("issuing-ca-with-root.pem")
```

## Destroying

Deleting a CA deletes its key and its records, and nothing that it signed can be revoked any more. The server therefore
refuses while the CA is active, has certificates that have not expired, was imported, or has a root whose key was never
exported. `terraform destroy` fails with the reason then. There are three ways on:

- Wait until the CA is of no use any more.
- Stop managing it, and keep it: use a [`removed` block](https://developer.hashicorp.com/terraform/language/resources/syntax#removing-resources).
- For a test system: set `force_destroy = true`, apply, and then destroy.

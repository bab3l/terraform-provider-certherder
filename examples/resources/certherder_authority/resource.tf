resource "certherder_issuer" "internal" {
  name    = "internal"
  builtin = {}
}

resource "certherder_authority" "ca_2027" {
  issuer_id           = certherder_issuer.internal.id
  method              = "generate"
  common_name         = "Example Issuing CA 2027"
  organization        = "Example"
  permitted_dns_names = ["example.internal"]
  activate            = true # only one CA of an issuer signs: see the guide before you add another

  lifecycle {
    prevent_destroy = true
  }
}

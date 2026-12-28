data "certherder_issuer" "internal" {
  name = "internal"
}

data "certherder_trust_bundle" "internal" {
  issuer_id = data.certherder_issuer.internal.id
}

output "trusted_cas" {
  value = data.certherder_trust_bundle.internal.pem
}

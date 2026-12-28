data "certherder_issuer" "internal" {
  name = "internal"
}

# The CA that signs now
data "certherder_authority" "active" {
  issuer_id = data.certherder_issuer.internal.id
}

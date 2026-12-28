resource "certherder_consumer" "web" {
  name          = "web"
  name_patterns = ["www.example.com"]
}

# A new password for every plan and apply. Only the one of the apply that creates the API key is used.
ephemeral "random_password" "web" {
  length  = 48
  special = false
}

locals {
  # Change it for a new API key, and with every other change to the key: that makes a new one too, which Vault then needs.
  web_key_version = 1
}

resource "certherder_credential" "web" {
  name              = "web"
  role              = "consumer"
  consumer_id       = certherder_consumer.web.id
  expires_at        = "2027-12-31T00:00:00Z"
  secret_wo         = ephemeral.random_password.web.result
  secret_wo_version = local.web_key_version
  delete_on_destroy = true

  lifecycle {
    create_before_destroy = true # the old key works until Vault has the new one
  }
}

# Vault gets the whole key in the same apply. It is in no plan and no state.
resource "vault_kv_secret_v2" "web" {
  mount = "secret"
  name  = "cert-herder/web"
  data_json_wo = jsonencode({
    api_key = "ch_${certherder_credential.web.key_id}.${ephemeral.random_password.web.result}"
  })
  data_json_wo_version = local.web_key_version
}

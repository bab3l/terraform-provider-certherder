package provider

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
)

// Mistakes that a plan finds. Each message says what is wrong.
func TestAccInvalid(t *testing.T) {
	accClient(t)
	const id = "00000000-0000-0000-0000-000000000001"
	authority := func(settings string) string {
		return `
resource "certherder_authority" "test" {
  issuer_id = "` + id + `"
  ` + settings + `
}`
	}
	for name, test := range map[string]struct{ config, message string }{
		"upper case": {`
resource "certherder_consumer" "test" {
  name          = "invalid"
  name_patterns = ["Upper.test"]
}`, `must be in lower case`},
		"two types of issuer": {`
resource "certherder_issuer" "test" {
  name    = "invalid"
  builtin = {}
  acme    = { directory_url = "https://acme.test/directory" }
}`, `one \(and only one\) of`},
		"other method for Vault": {`
resource "certherder_destination" "test" {
  name = "invalid"
  vault_kv = {
    address       = "http://vault:8200"
    mount         = "secret"
    path_template = "certs/{name}"
    auth = {
      method           = "approle"
      role_id          = "role"
      token_wo         = "a-token"
      token_wo_version = 1
    }
  }
}`, `token_wo\s+cannot\s+be\s+used\s+with\s+the\s+method\s+approle`},
		"secret without version": {`
resource "certherder_destination" "test" {
  name = "invalid"
  vault_kv = {
    address       = "http://vault:8200"
    mount         = "secret"
    path_template = "certs/{name}"
    auth          = { method = "token", token_wo = "a-token" }
  }
}`, `token_wo_version`},
		"short secret": {`
resource "certherder_credential" "test" {
  name              = "invalid"
  role              = "admin"
  expires_at        = "2098-01-01T00:00:00Z"
  secret_wo         = "short"
  secret_wo_version = 1
}`, `must\s+have\s+43\s+to\s+64\s+characters`},
		"time": {`
resource "certherder_credential" "test" {
  name              = "invalid"
  role              = "admin"
  expires_at        = "tomorrow"
  secret_wo         = "0123456789012345678901234567890123456789012"
  secret_wo_version = 1
}`, `must\s+be\s+a\s+time`},
		"certificate without issuer": {`
resource "certherder_certificate" "test" {
  name    = "invalid"
  domains = ["invalid.test"]
}`, `provider_kind`},
		"name with a space": {`
resource "certherder_certificate" "test" {
  name          = "invalid "
  provider_kind = "manual"
  domains       = ["invalid.test"]
}`, `must\s+not\s+be\s+empty\s+or\s+have\s+spaces`},
		"ACME without a CA": {`
resource "certherder_certificate" "test" {
  name          = "invalid"
  provider_kind = "acme"
  domains       = ["invalid.test"]
}`, `needs\s+issuer_id\s+or\s+acme_provider`},
		"internal without issuer": {`
resource "certherder_certificate" "test" {
  name          = "invalid"
  provider_kind = "internal"
  domains       = ["invalid.test"]
}`, `internal\s+needs\s+issuer_id`},
		"CA without a name":        {authority(`method = "generate"`), `needs\s+common_name`},
		"import without key":       {authority(`method = "import"`), `needs\s+private_key_pem_wo`},
		"request with constraints": {authority("method = \"csr\"\n  common_name = \"x\"\n  permitted_dns_names = [\"x.test\"]"), `permitted_dns_names\s+cannot\s+be\s+used`},
		"root lifetime without root": {
			authority("method = \"generate\"\n  common_name = \"x\"\n  root_lifetime_seconds = 1\n  same_root_as = \"" + id + `"`), `cannot\s+be\s+used\s+with\s+same_root_as`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			acceptance(t, resource.TestStep{Config: test.config, PlanOnly: true, ExpectError: matching(test.message)})
		})
	}
}

package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	certherder "github.com/bab3l/go-cert-herder"
)

func credentialConfig(expires, secret, version string) string {
	return `
resource "certherder_consumer" "test" {
  name          = "credential-test"
  name_patterns = ["credential.test"]
}
resource "certherder_credential" "test" {
  name              = "credential-test"
  role              = "consumer"
  consumer_id       = certherder_consumer.test.id
  expires_at        = "` + expires + `"
  secret_wo         = "` + secret + `"
  secret_wo_version = ` + version + `
  delete_on_destroy = true
}
data "certherder_credential" "test" {
  name       = "credential-test"
  depends_on = [certherder_credential.test]
}`
}

func TestAccCredential(t *testing.T) {
	c := accClient(t)
	const address = "certherder_credential.test"
	first, second := strings.Repeat("a", 43), strings.Repeat("b", 64)
	created := credentialConfig("2098-01-01T00:00:00Z", first, "1")
	var id, key string
	works := func(secret string) resource.TestCheckFunc {
		return func(s *terraform.State) error {
			key = "ch_" + s.RootModule().Resources[address].Primary.Attributes["key_id"] + "." + secret
			client, err := certherder.New(c.GetConfig().Servers[0].URL, key)
			if err != nil {
				return err
			}
			_, _, err = client.CertificatesAPI.ListCertificates(context.Background()).Execute()
			return err
		}
	}
	acceptance(t,
		resource.TestStep{Config: created, Check: all(remember(address, &id), works(first), noAttr(address, "secret_wo"),
			resource.TestCheckResourceAttrPair("data.certherder_credential.test", "key_id", address, "key_id"))},
		noChanges(created),
		importing(address, "secret_wo_version", "delete_on_destroy"),
		resource.TestStep{ // the same time
			Config:           credentialConfig("2098-01-01T08:00:00+08:00", first, "1"),
			ConfigPlanChecks: action(address, plancheck.ResourceActionUpdate), Check: withID(address, func(v string) error { return equal("ID", v, id) }),
		},
		resource.TestStep{
			Config:           credentialConfig("2098-01-01T08:00:00+08:00", second, "2"),
			ConfigPlanChecks: action(address, plancheck.ResourceActionDestroyBeforeCreate),
			Check:            all(different(address, &id), works(second), remember(address, &id)),
		},
		resource.TestStep{ // someone deletes it
			PreConfig: must(t, func(ctx context.Context) error {
				_, err := c.CredentialsAPI.DeleteCredential(ctx, id).Execute()
				return err
			}),
			Config:           credentialConfig("2098-01-01T08:00:00+08:00", second, "2"),
			ConfigPlanChecks: action(address, plancheck.ResourceActionCreate), Check: different(address, &id),
		},
	)
}

// Without delete_on_destroy, the key is revoked and stays in the list.
func TestAccCredentialRevoke(t *testing.T) {
	c := accClient(t)
	var id string
	t.Cleanup(func() { // runs after the test has destroyed everything
		for o, err := range certherder.All(c.CredentialsAPI.ListCredentials(context.Background())) {
			if err != nil {
				t.Fatal(err)
			}
			if o.Id == id {
				if o.RevokedAt == nil {
					t.Error("the key is not revoked")
				}
				return
			}
		}
		t.Error("the key is not in the list")
	})
	const address = "certherder_credential.test"
	config := `
resource "certherder_credential" "test" {
  name              = "credential-revoke"
  role              = "viewer"
  expires_at        = "2098-01-01T00:00:00Z"
  secret_wo         = "` + strings.Repeat("c", 43) + `"
  secret_wo_version = 1
}`
	resource.Test(t, resource.TestCase{ProtoV6ProviderFactories: factories, Steps: []resource.TestStep{
		{Config: config, Check: remember(address, &id)},
		{ // someone revokes it
			PreConfig: must(t, func(ctx context.Context) error {
				_, err := c.CredentialsAPI.RevokeCredential(ctx, id).Execute()
				return err
			}),
			Config: config, ConfigPlanChecks: action(address, plancheck.ResourceActionCreate), Check: all(different(address, &id), remember(address, &id)),
		},
	}})
}

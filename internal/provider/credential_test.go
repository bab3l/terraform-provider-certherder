package provider

import (
	"context"
	"errors"
	"fmt"
	"os"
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
		importing(address, "secret_wo_version"),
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

// Someone revokes the key: Terraform makes another. Destroying deletes the key, and so the consumer can go too.
func TestAccCredentialRevoked(t *testing.T) {
	c := accClient(t)
	const address = "certherder_credential.test"
	config := `
resource "certherder_credential" "test" {
  name              = "credential-revoke"
  role              = "viewer"
  expires_at        = "2098-01-01T00:00:00Z"
  secret_wo         = "` + strings.Repeat("c", 43) + `"
  secret_wo_version = 1
}`
	var id string
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy: func(*terraform.State) error {
			if _, _, err := c.CredentialsAPI.GetCredential(context.Background(), id).Execute(); !certherder.IsNotFound(err) {
				return fmt.Errorf("the key is still in the list: %w", err)
			}
			return nil
		},
		Steps: []resource.TestStep{
			{Config: config, Check: remember(address, &id)},
			{
				PreConfig: must(t, func(ctx context.Context) error {
					_, err := c.CredentialsAPI.RevokeCredential(ctx, id).Execute()
					return err
				}),
				Config: config, ConfigPlanChecks: action(address, plancheck.ResourceActionCreate), Check: all(different(address, &id), remember(address, &id)),
			},
		},
	})
}

// The example of the documentation, as it is: whatever replaces the API key, Vault gets the new one.
func TestAccCredentialExample(t *testing.T) {
	c := accClient(t)
	b, err := os.ReadFile("../../examples/resources/certherder_credential/resource.tf")
	if err != nil {
		t.Fatal(err)
	}
	example := `
provider "vault" {
  address          = "` + os.Getenv("VAULT_ADDR") + `"
  skip_child_token = true
}
` + strings.ReplaceAll(string(b), "2027-12-31T", "2097-12-31T")
	var last string
	works := func(*terraform.State) error {
		stored, err := vaultRead("cert-herder/web")
		if err != nil {
			return err
		}
		key := stored["api_key"].(string)
		if key == last {
			return errors.New("Vault still has the old key")
		}
		last = key
		client, err := certherder.New(c.GetConfig().Servers[0].URL, key)
		if err != nil {
			return err
		}
		_, _, err = client.CertificatesAPI.ListCertificates(context.Background()).Execute()
		return err
	}
	change := func(config, old, value string) string {
		if !strings.Contains(config, old) {
			t.Fatalf("the example lacks %q", old)
		}
		return strings.Replace(config, old, value, 1)
	}
	otherTime := change(example, "2097-12-31T", "2098-12-31T")
	otherVersion := change(otherTime, "secret_wo_version = 1", "secret_wo_version = 2")
	resource.ParallelTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories, ExternalProviders: vaultAndRandom,
		Steps: []resource.TestStep{
			{Config: example, Check: works},
			noChanges(example),
			{Config: otherTime, Check: works},
			{Config: otherVersion, Check: works},
			noChanges(otherVersion),
		},
	})
}

var vaultAndRandom = map[string]resource.ExternalProvider{
	"vault": {Source: "hashicorp/vault", VersionConstraint: "~> 5.0"}, "random": {Source: "hashicorp/random", VersionConstraint: "~> 3.7"},
}

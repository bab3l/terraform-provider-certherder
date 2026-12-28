package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"

	certherder "github.com/bab3l/go-cert-herder"
)

func TestAccConsumer(t *testing.T) {
	c := accClient(t)
	const address = "certherder_consumer.test"
	const minimal = `
resource "certherder_consumer" "test" {
  name          = "consumer-test"
  name_patterns = ["*.consumer.test"]
}`
	const full = `
resource "certherder_profile" "test" {
  name          = "consumer-test"
  usage         = "server"
  key_type      = "ec256"
  name_patterns = ["**"]
  lifecycle {
    create_before_destroy = true # so that it is deleted after the consumer's update
  }
}
resource "certherder_issuer" "test" {
  name    = "consumer-test"
  builtin = {}
  lifecycle {
    create_before_destroy = true
  }
}
resource "certherder_consumer" "test" {
  name          = "consumer-test-2"
  name_patterns = ["*.consumer.test", "consumer.test"]
  profile_ids   = [certherder_profile.test.id]
  issuer_ids    = [certherder_issuer.test.id]
}
data "certherder_consumer" "id" {
  id = certherder_consumer.test.id
}
data "certherder_consumer" "name" {
  name = certherder_consumer.test.name
}`
	var id string
	acceptance(t,
		resource.TestStep{
			Config: minimal,
			Check: all(is(address, "name", "consumer-test"), is(address, "name_patterns.#", "1"),
				noAttr(address, "profile_ids.#"), noAttr(address, "issuer_ids.#"), remember(address, &id)),
		},
		noChanges(minimal),
		importing(address),
		importingAs(address, "consumer-test"),
		resource.TestStep{
			Config: full, ConfigPlanChecks: action(address, plancheck.ResourceActionUpdate),
			Check: all(is(address, "name", "consumer-test-2"), is(address, "name_patterns.#", "2"),
				is(address, "profile_ids.#", "1"), is(address, "issuer_ids.#", "1"),
				resource.TestCheckResourceAttrPair("data.certherder_consumer.id", "issuer_ids.#", address, "issuer_ids.#"),
				resource.TestCheckResourceAttrPair("data.certherder_consumer.name", "id", address, "id")),
		},
		noChanges(full),
		importing(address),
		resource.TestStep{ // clears the lists
			Config: minimal, ConfigPlanChecks: action(address, plancheck.ResourceActionUpdate),
			Check: withID(address, func(id string) error {
				o, _, err := c.ConsumersAPI.GetConsumer(context.Background(), id).Execute()
				if err != nil {
					return err
				}
				return equal("profiles and issuers", len(o.ProfileIds)+len(o.IssuerIds), 0)
			}),
		},
		resource.TestStep{ // someone changes it: Terraform changes it back
			PreConfig: must(t, func(ctx context.Context) error {
				_, _, err := c.ConsumersAPI.PatchConsumer(ctx, id).ConsumerPatch(certherder.ConsumerPatch{NamePatterns: []string{"other.test"}}).Execute()
				return err
			}),
			Config: minimal, ConfigPlanChecks: action(address, plancheck.ResourceActionUpdate),
			Check: resource.TestCheckTypeSetElemAttr(address, "name_patterns.*", "*.consumer.test"),
		},
		resource.TestStep{ // someone deletes it: Terraform makes another
			PreConfig: must(t, func(ctx context.Context) error {
				_, err := c.ConsumersAPI.DeleteConsumer(ctx, id).Execute()
				return err
			}),
			Config: minimal, ConfigPlanChecks: action(address, plancheck.ResourceActionCreate),
			Check: different(address, &id),
		},
	)
}

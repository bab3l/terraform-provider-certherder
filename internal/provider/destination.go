package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	certherder "github.com/bab3l/go-cert-herder"
)

type destinationModel struct {
	ID      types.String  `tfsdk:"id"`
	Name    types.String  `tfsdk:"name"`
	VaultKV *vaultKVModel `tfsdk:"vault_kv"`
}

type vaultKVModel struct {
	Address      types.String    `tfsdk:"address"`
	Namespace    types.String    `tfsdk:"namespace"`
	Mount        types.String    `tfsdk:"mount"`
	PathTemplate types.String    `tfsdk:"path_template"`
	CAPEM        types.String    `tfsdk:"ca_pem"`
	Auth         *vaultAuthModel `tfsdk:"auth"`
}

// vaultServerAttributes are those that destinations and issuers in Vault share.
func vaultServerAttributes() map[string]schema.Attribute {
	return map[string]schema.Attribute{
		"address":   schema.StringAttribute{Required: true, Validators: []validator.String{notEmpty}, MarkdownDescription: "Address of the server, which must be `https://`."},
		"namespace": schema.StringAttribute{Optional: true, Validators: []validator.String{notEmpty}, MarkdownDescription: "Vault namespace."},
		"ca_pem": schema.StringAttribute{
			Optional: true, Validators: []validator.String{notEmpty}, MarkdownDescription: "PEM certificates of the CAs to trust for this server. Without it, the system's are.",
		},
		"auth": vaultAuthAttribute(),
	}
}

var destinations = &object[destinationModel, certherder.Destination]{
	name: "destination", title: "destination",
	schema: func(context.Context) schema.Schema {
		kv := vaultServerAttributes()
		kv["mount"] = schema.StringAttribute{Required: true, Validators: []validator.String{notEmpty}, MarkdownDescription: "Mount of the KV engine, which must have version 2."}
		kv["path_template"] = schema.StringAttribute{
			Required: true, Validators: []validator.String{notEmpty},
			MarkdownDescription: "Path below the mount, such as `certs/{consumer}/{name}`. The placeholders are `{tenant}`, `{consumer}`, `{name}` and " +
				"`{certificate_id}`, and one of the last two is required. It cannot change while certificates use the destination.",
		}
		return schema.Schema{
			MarkdownDescription: "A place to which cert-herder delivers certificates with their private keys. " +
				"What was delivered stays there when a certificate or the destination is deleted.",
			Attributes: map[string]schema.Attribute{
				"id":   idAttribute(),
				"name": nameAttribute("Unique name."),
				"vault_kv": schema.SingleNestedAttribute{
					Required: true, Attributes: kv,
					MarkdownDescription: "A KV version 2 engine of HashiCorp Vault or OpenBao. After a change of `address` or `auth.method` the server forgets the " +
						"secret, and the provider sends it again.",
				},
			},
		}
	},
	create: func(ctx context.Context, c *certherder.Client, plan, config *destinationModel) (*certherder.Destination, error) {
		kv := plan.VaultKV
		token, secretID := config.VaultKV.Auth.secrets(nil, false)
		o, _, err := c.DestinationsAPI.CreateDestination(ctx).IdempotencyKey(certherder.NewIdempotencyKey()).DestinationInput(certherder.DestinationInput{
			Name: plan.Name.ValueString(),
			Type: certherder.DESTINATIONTYPE_VAULT_KV,
			Config: certherder.VaultKVConfig{
				Address: kv.Address.ValueString(), Namespace: kv.Namespace.ValueStringPointer(), Mount: kv.Mount.ValueString(),
				PathTemplate: kv.PathTemplate.ValueString(), CaPem: kv.CAPEM.ValueStringPointer(), Auth: *kv.Auth.api(),
			},
			Secrets: certherder.DestinationSecrets{Token: token, SecretId: secretID},
		}).Execute()
		return o, err
	},
	update: func(ctx context.Context, c *certherder.Client, plan, config, state *destinationModel, revision *int64) (*certherder.Destination, error) {
		kv, old := plan.VaultKV, state.VaultKV
		dropped := !kv.Address.Equal(old.Address) || !kv.Auth.Method.Equal(old.Auth.Method)
		token, secretID := config.VaultKV.Auth.secrets(old.Auth, dropped)
		o, _, err := c.DestinationsAPI.PatchDestination(ctx, plan.ID.ValueString()).DestinationPatch(certherder.DestinationPatch{
			Name: sent(plan.Name),
			Config: &certherder.VaultKVConfigPatch{
				Address: sent(kv.Address), Namespace: sent(kv.Namespace), Mount: sent(kv.Mount),
				PathTemplate: sent(kv.PathTemplate), CaPem: sent(kv.CAPEM), Auth: kv.Auth.api(),
			},
			Secrets:  &certherder.DestinationSecrets{Token: token, SecretId: secretID},
			Revision: revision,
		}).Execute()
		return o, err
	},
	read: func(ctx context.Context, c *certherder.Client, m *destinationModel) (*certherder.Destination, error) {
		return getDestination(ctx, c, m.ID.ValueString())
	},
	remove: func(ctx context.Context, c *certherder.Client, m *destinationModel) error {
		_, err := c.DestinationsAPI.DeleteDestination(ctx, m.ID.ValueString()).Execute()
		return err
	},
	set: func(m *destinationModel, o *certherder.Destination) {
		var before *vaultAuthModel
		if m.VaultKV != nil {
			before = m.VaultKV.Auth
		}
		m.ID, m.Name = types.StringValue(o.Id), types.StringValue(o.Name)
		m.VaultKV = &vaultKVModel{
			Address: types.StringValue(o.Config.Address), Namespace: text(o.Config.Namespace), Mount: types.StringValue(o.Config.Mount),
			PathTemplate: types.StringValue(o.Config.PathTemplate), CAPEM: text(o.Config.CaPem), Auth: before.set(&o.Config.Auth),
		}
	},
	revision: func(o *certherder.Destination) int64 { return o.Revision },
	lookup: lookup[certherder.Destination]{
		name: "name",
		id:   func(o *certherder.Destination) string { return o.Id },
		find: byID(getDestination, func(ctx context.Context, c *certherder.Client, q map[string]string) ([]certherder.Destination, error) {
			return certherder.ListAll(c.DestinationsAPI.ListDestinations(ctx).Name(q["name"]))
		}),
	},
}

func getDestination(ctx context.Context, c *certherder.Client, id string) (*certherder.Destination, error) {
	o, _, err := c.DestinationsAPI.GetDestination(ctx, id).Execute()
	return o, err
}

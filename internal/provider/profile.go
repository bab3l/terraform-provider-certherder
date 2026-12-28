package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	certherder "github.com/bab3l/go-cert-herder"
)

type profileModel struct {
	ID                 types.String `tfsdk:"id"`
	Name               types.String `tfsdk:"name"`
	Usage              types.String `tfsdk:"usage"`
	KeyType            types.String `tfsdk:"key_type"`
	LifetimeSeconds    types.Int64  `tfsdk:"lifetime_seconds"`
	RenewalLeadSeconds types.Int64  `tfsdk:"renewal_lead_seconds"`
	ReuseKey           types.Bool   `tfsdk:"reuse_key"`
	NamePatterns       types.Set    `tfsdk:"name_patterns"`
}

func secondsAttribute(text string) schema.Int64Attribute {
	return schema.Int64Attribute{Optional: true, Validators: []validator.Int64{int64validator.AtLeast(1)}, MarkdownDescription: text}
}

var profiles = &object[profileModel, certherder.Profile]{
	name: "profile", title: "profile",
	schema: func(context.Context) schema.Schema {
		return schema.Schema{
			MarkdownDescription: "Rules for issuing certificates. Changes apply to certificates from their next renewal.",
			Attributes: map[string]schema.Attribute{
				"id":   idAttribute(),
				"name": nameAttribute("Unique name."),
				"usage": schema.StringAttribute{
					Required: true, Validators: []validator.String{stringvalidator.OneOf("server", "client", "both")},
					MarkdownDescription: "What the certificates are for: `server`, `client` or `both`. ACME CAs do not issue client certificates.",
				},
				"key_type": schema.StringAttribute{
					Required: true, Validators: []validator.String{stringvalidator.OneOf("ec256", "ec384", "rsa2048")},
					MarkdownDescription: "Type of new private keys: `ec256`, `ec384` or `rsa2048`.",
				},
				"lifetime_seconds": secondsAttribute("How long certificates are valid, at least 3600. ACME CAs choose this themselves. Without it, the CA decides."),
				"renewal_lead_seconds": secondsAttribute("How long before expiry to renew at the latest, for certificates that do not say so themselves. " +
					"Without it, the server decides."),
				"reuse_key": schema.BoolAttribute{
					Optional: true, Computed: true, Default: booldefault.StaticBool(false),
					MarkdownDescription: "Keep the private key at renewal, unless others may have it. Default: `false`.",
				},
				"name_patterns": namePatternsAttribute(),
			},
		}
	},
	create: func(ctx context.Context, c *certherder.Client, plan, _ *profileModel) (*certherder.Profile, error) {
		o, _, err := c.ProfilesAPI.CreateProfile(ctx).IdempotencyKey(certherder.NewIdempotencyKey()).ProfileInput(certherder.ProfileInput{
			Name:               plan.Name.ValueString(),
			Usage:              certherder.ProfileUsage(plan.Usage.ValueString()),
			KeyType:            certherder.KeyType(plan.KeyType.ValueString()),
			LifetimeSeconds:    plan.LifetimeSeconds.ValueInt64Pointer(),
			RenewalLeadSeconds: plan.RenewalLeadSeconds.ValueInt64Pointer(),
			ReuseKey:           plan.ReuseKey.ValueBoolPointer(),
			NamePatterns:       list(plan.NamePatterns),
		}).Execute()
		return o, err
	},
	update: func(ctx context.Context, c *certherder.Client, plan, _, _ *profileModel, revision *int64) (*certherder.Profile, error) {
		o, _, err := c.ProfilesAPI.PatchProfile(ctx, plan.ID.ValueString()).ProfilePatch(certherder.ProfilePatch{
			Name:               sent(plan.Name),
			Usage:              enum[certherder.ProfileUsage](plan.Usage),
			KeyType:            enum[certherder.KeyType](plan.KeyType),
			LifetimeSeconds:    *certherder.NewNullableInt64(plan.LifetimeSeconds.ValueInt64Pointer()),
			RenewalLeadSeconds: *certherder.NewNullableInt64(plan.RenewalLeadSeconds.ValueInt64Pointer()),
			ReuseKey:           plan.ReuseKey.ValueBoolPointer(),
			NamePatterns:       list(plan.NamePatterns),
			Revision:           revision,
		}).Execute()
		return o, err
	},
	read: func(ctx context.Context, c *certherder.Client, m *profileModel) (*certherder.Profile, error) {
		return getProfile(ctx, c, m.ID.ValueString())
	},
	remove: func(ctx context.Context, c *certherder.Client, m *profileModel) error {
		_, err := c.ProfilesAPI.DeleteProfile(ctx, m.ID.ValueString()).Execute()
		return err
	},
	set: func(m *profileModel, o *certherder.Profile) {
		m.ID, m.Name = types.StringValue(o.Id), types.StringValue(o.Name)
		m.Usage, m.KeyType = text(&o.Usage), text(&o.KeyType)
		m.LifetimeSeconds, m.RenewalLeadSeconds = types.Int64PointerValue(o.LifetimeSeconds), types.Int64PointerValue(o.RenewalLeadSeconds)
		m.ReuseKey, m.NamePatterns = types.BoolValue(o.ReuseKey), setOf(m.NamePatterns, o.NamePatterns)
	},
	revision: func(o *certherder.Profile) int64 { return o.Revision },
	lookup: lookup[certherder.Profile]{
		name: "name",
		id:   func(o *certherder.Profile) string { return o.Id },
		find: byID(getProfile, func(ctx context.Context, c *certherder.Client, q map[string]string) ([]certherder.Profile, error) {
			return certherder.ListAll(c.ProfilesAPI.ListProfiles(ctx).Name(q["name"]))
		}),
	},
}

func getProfile(ctx context.Context, c *certherder.Client, id string) (*certherder.Profile, error) {
	o, _, err := c.ProfilesAPI.GetProfile(ctx, id).Execute()
	return o, err
}

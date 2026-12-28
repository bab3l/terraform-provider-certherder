package provider

import (
	"context"
	"errors"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	certherder "github.com/bab3l/go-cert-herder"
)

type consumerModel struct {
	ID           types.String `tfsdk:"id"`
	Name         types.String `tfsdk:"name"`
	NamePatterns types.Set    `tfsdk:"name_patterns"`
	ProfileIDs   types.Set    `tfsdk:"profile_ids"`
	IssuerIDs    types.Set    `tfsdk:"issuer_ids"`
}

func nameAttribute(text string) schema.StringAttribute {
	return schema.StringAttribute{Required: true, Validators: []validator.String{notEmpty}, MarkdownDescription: text}
}

func namePatternsAttribute() schema.SetAttribute {
	return schema.SetAttribute{
		Required: true, ElementType: types.StringType,
		Validators: []validator.Set{setvalidator.SizeAtLeast(1), setvalidator.ValueStringsAre(lowerCase)},
		MarkdownDescription: "Permitted names in certificates, such as `*.example.com`. " +
			"`*` stands for part of a label, and `**` for anything.",
	}
}

func idsAttribute(text string) schema.SetAttribute {
	return schema.SetAttribute{
		Optional: true, ElementType: types.StringType, MarkdownDescription: text,
		Validators: []validator.Set{setvalidator.ValueStringsAre(uuidText)},
	}
}

var consumers = &object[consumerModel, certherder.Consumer]{
	name: "consumer", title: "consumer",
	schema: func(context.Context) schema.Schema {
		return schema.Schema{
			MarkdownDescription: "An application, host or team that owns certificates, limited to the names, profiles and issuers listed here. " +
				"It can be deleted once it has no certificates and API keys.",
			Attributes: map[string]schema.Attribute{
				"id":            idAttribute(),
				"name":          nameAttribute("Unique name. It can be part of delivery paths."),
				"name_patterns": namePatternsAttribute(),
				"profile_ids":   idsAttribute("IDs of the profiles that its certificates may use."),
				"issuer_ids":    idsAttribute("IDs of the issuers that its certificates may use."),
			},
		}
	},
	create: func(ctx context.Context, c *certherder.Client, plan, _ *consumerModel) (*certherder.Consumer, error) {
		in := certherder.ConsumerInput{
			Name:         plan.Name.ValueString(),
			NamePatterns: list(plan.NamePatterns),
			ProfileIds:   list(plan.ProfileIDs),
			IssuerIds:    list(plan.IssuerIDs),
		}
		o, _, err := c.ConsumersAPI.CreateConsumer(ctx).ConsumerInput(in).IdempotencyKey(certherder.NewIdempotencyKey()).Execute()
		return o, err
	},
	update: func(ctx context.Context, c *certherder.Client, plan, _, _ *consumerModel, revision *int64) (*certherder.Consumer, error) {
		in := certherder.ConsumerPatch{
			Name:         sent(plan.Name),
			NamePatterns: list(plan.NamePatterns),
			ProfileIds:   list(plan.ProfileIDs),
			IssuerIds:    list(plan.IssuerIDs),
			Revision:     revision,
		}
		o, _, err := c.ConsumersAPI.PatchConsumer(ctx, plan.ID.ValueString()).ConsumerPatch(in).Execute()
		return o, err
	},
	read: func(ctx context.Context, c *certherder.Client, m *consumerModel) (*certherder.Consumer, error) {
		return getConsumer(ctx, c, m.ID.ValueString())
	},
	remove: func(ctx context.Context, c *certherder.Client, m *consumerModel) error {
		_, err := c.ConsumersAPI.DeleteConsumer(ctx, m.ID.ValueString()).Execute()
		if certherder.ErrorCode(err) == certherder.APIERRORCODE_IN_USE {
			err = errors.New(err.Error() + "\n\nIt still has certificates or API keys. Revoked API keys count too, until they are deleted: " +
				"see delete_on_destroy of certherder_credential")
		}
		return err
	},
	set: func(m *consumerModel, o *certherder.Consumer) {
		m.ID, m.Name = types.StringValue(o.Id), types.StringValue(o.Name)
		m.NamePatterns = setOf(m.NamePatterns, o.NamePatterns)
		m.ProfileIDs, m.IssuerIDs = setOf(m.ProfileIDs, o.ProfileIds), setOf(m.IssuerIDs, o.IssuerIds)
	},
	revision: func(o *certherder.Consumer) int64 { return o.Revision },
	lookup: lookup[certherder.Consumer]{
		name: "name",
		id:   func(o *certherder.Consumer) string { return o.Id },
		find: byID(getConsumer, func(ctx context.Context, c *certherder.Client, q map[string]string) ([]certherder.Consumer, error) {
			return certherder.ListAll(c.ConsumersAPI.ListConsumers(ctx).Name(q["name"]))
		}),
	},
}

func getConsumer(ctx context.Context, c *certherder.Client, id string) (*certherder.Consumer, error) {
	o, _, err := c.ConsumersAPI.GetConsumer(ctx, id).Execute()
	return o, err
}

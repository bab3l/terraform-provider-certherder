package provider

import (
	"context"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	certherder "github.com/bab3l/go-cert-herder"
)

type dnsZoneModel struct {
	ID           types.String `tfsdk:"id"`
	DNSProvider  types.String `tfsdk:"dns_provider"`
	Domain       types.String `tfsdk:"domain"`
	HostedZoneID types.String `tfsdk:"hosted_zone_id"`
	Region       types.String `tfsdk:"region"`
	RoleARN      types.String `tfsdk:"role_arn"`
}

var dnsZones = &object[dnsZoneModel, certherder.DNSZone]{
	name: "dns_zone", title: "DNS zone",
	schema: func(context.Context) schema.Schema {
		return schema.Schema{
			MarkdownDescription: "A DNS zone in which cert-herder may create the records that prove ownership to ACME CAs (`dns-01`).",
			Attributes: map[string]schema.Attribute{
				"id": idAttribute(),
				"dns_provider": schema.StringAttribute{
					Optional: true, Computed: true, Default: stringdefault.StaticString("route53"),
					Validators:          []validator.String{stringvalidator.OneOf("route53")},
					MarkdownDescription: "Where the zone is hosted. Only `route53`, the default, is possible.",
				},
				"domain": schema.StringAttribute{
					Required: true, MarkdownDescription: "Domain of the zone, such as `example.com`.",
					Validators: []validator.String{lowerCase, stringvalidator.RegexMatches(regexp.MustCompile(`[^.]$`), "must not end in a dot")},
				},
				"hosted_zone_id": schema.StringAttribute{
					Required: true, MarkdownDescription: "ID of the hosted zone in Route 53.",
					Validators: []validator.String{stringvalidator.RegexMatches(regexp.MustCompile(`^[A-Z0-9]+$`), "must have only capital letters and digits, without /hostedzone/")},
				},
				"region": schema.StringAttribute{
					Optional: true, Validators: []validator.String{notEmpty}, MarkdownDescription: "AWS region for the requests.",
				},
				"role_arn": schema.StringAttribute{
					Optional: true, Validators: []validator.String{notEmpty},
					MarkdownDescription: "ARN of an IAM role to assume. Without one, the server uses its own AWS identity.",
				},
			},
		}
	},
	create: func(ctx context.Context, c *certherder.Client, plan, _ *dnsZoneModel) (*certherder.DNSZone, error) {
		o, _, err := c.DNSZonesAPI.CreateDNSZone(ctx).IdempotencyKey(certherder.NewIdempotencyKey()).DNSZoneInput(certherder.DNSZoneInput{
			Provider:     certherder.DNSProvider(plan.DNSProvider.ValueString()),
			Domain:       plan.Domain.ValueString(),
			HostedZoneId: plan.HostedZoneID.ValueString(),
			Region:       plan.Region.ValueStringPointer(),
			RoleArn:      plan.RoleARN.ValueStringPointer(),
		}).Execute()
		return o, err
	},
	update: func(ctx context.Context, c *certherder.Client, plan, _, _ *dnsZoneModel, revision *int64) (*certherder.DNSZone, error) {
		o, _, err := c.DNSZonesAPI.PatchDNSZone(ctx, plan.ID.ValueString()).DNSZonePatch(certherder.DNSZonePatch{
			Provider:     enum[certherder.DNSProvider](plan.DNSProvider),
			Domain:       sent(plan.Domain),
			HostedZoneId: sent(plan.HostedZoneID),
			Region:       sent(plan.Region),
			RoleArn:      sent(plan.RoleARN),
			Revision:     revision,
		}).Execute()
		return o, err
	},
	read: func(ctx context.Context, c *certherder.Client, m *dnsZoneModel) (*certherder.DNSZone, error) {
		return getDNSZone(ctx, c, m.ID.ValueString())
	},
	remove: func(ctx context.Context, c *certherder.Client, m *dnsZoneModel) error {
		_, err := c.DNSZonesAPI.DeleteDNSZone(ctx, m.ID.ValueString()).Execute()
		return err
	},
	set: func(m *dnsZoneModel, o *certherder.DNSZone) {
		m.ID, m.DNSProvider = types.StringValue(o.Id), text(&o.Provider)
		m.Domain, m.HostedZoneID = types.StringValue(o.Domain), types.StringValue(o.HostedZoneId)
		m.Region, m.RoleARN = text(o.Region), text(o.RoleArn)
	},
	revision: func(o *certherder.DNSZone) int64 { return o.Revision },
	lookup: lookup[certherder.DNSZone]{
		name: "domain",
		id:   func(o *certherder.DNSZone) string { return o.Id },
		find: byID(getDNSZone, func(ctx context.Context, c *certherder.Client, q map[string]string) ([]certherder.DNSZone, error) {
			return certherder.ListAll(c.DNSZonesAPI.ListDNSZones(ctx).Domain(q["domain"]))
		}),
	},
}

func getDNSZone(ctx context.Context, c *certherder.Client, id string) (*certherder.DNSZone, error) {
	o, _, err := c.DNSZonesAPI.GetDNSZone(ctx, id).Execute()
	return o, err
}

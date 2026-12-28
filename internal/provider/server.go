package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	certherder "github.com/bab3l/go-cert-herder"
)

// clientDataSource is what data sources without a resource share.
type clientDataSource struct{ client *certherder.Client }

func (d *clientDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.client = clientOf(req.ProviderData, &resp.Diagnostics)
}

func newTrustBundleDataSource() datasource.DataSource { return &trustBundleDataSource{} }

type trustBundleDataSource struct{ clientDataSource }

type trustBundleModel struct {
	IssuerID types.String `tfsdk:"issuer_id"`
	PEM      types.String `tfsdk:"pem"`
}

func (d *trustBundleDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_trust_bundle"
}

func (d *trustBundleDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "The CA certificates to trust for an issuer of the type `builtin` or `vault_pki`. They change when a CA is rotated, so apply regularly, " +
			"or let the programs fetch them from cert-herder. If there is no CA to trust, for example because the only one was revoked, reading fails: stop using an older bundle then.",
		Attributes: map[string]schema.Attribute{
			"issuer_id": schema.StringAttribute{Required: true, Validators: []validator.String{uuidText}, MarkdownDescription: "ID of the issuer."},
			"pem":       schema.StringAttribute{Computed: true, MarkdownDescription: "The certificates in PEM."},
		},
	}
}

func (d *trustBundleDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m trustBundleModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() || !configured(d.client, &resp.Diagnostics) {
		return
	}
	pem, _, err := d.client.BuiltInCAAPI.GetIssuerTrustBundle(ctx, m.IssuerID.ValueString()).Execute()
	if err != nil {
		resp.Diagnostics.Append(failure("read the trust bundle", err))
		return
	}
	m.PEM = types.StringValue(pem)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func newVersionDataSource() datasource.DataSource { return &versionDataSource{} }

type versionDataSource struct{ clientDataSource }

type versionModel struct {
	Version    types.String `tfsdk:"version"`
	APIVersion types.String `tfsdk:"api_version"`
}

func (d *versionDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_version"
}

func (d *versionDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "The version of the server.",
		Attributes: map[string]schema.Attribute{
			"version":     schema.StringAttribute{Computed: true, MarkdownDescription: "Version of the server, such as `0.3.0`, or `dev` for a build that is not a release."},
			"api_version": schema.StringAttribute{Computed: true, MarkdownDescription: "Version of its API, such as `1.0`."},
		},
	}
}

func (d *versionDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	if !configured(d.client, &resp.Diagnostics) {
		return
	}
	v, err := d.client.ServerVersion(ctx)
	if err != nil {
		resp.Diagnostics.Append(failure("read the server's version", err))
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &versionModel{types.StringValue(v.Version), types.StringValue(v.ApiVersion)})...)
}

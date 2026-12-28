package provider

import (
	"cmp"
	"context"

	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	certherder "github.com/bab3l/go-cert-herder"
)

func newPrivateKeyEphemeral() ephemeral.EphemeralResource { return &privateKeyEphemeral{} }

type privateKeyEphemeral struct{ client *certherder.Client }

var _ ephemeral.EphemeralResourceWithConfigure = (*privateKeyEphemeral)(nil)

type privateKeyModel struct {
	CertificateID  types.String `tfsdk:"certificate_id"`
	VersionID      types.String `tfsdk:"version_id"`
	PrivateKeyPEM  types.String `tfsdk:"private_key_pem"`
	CertificatePEM types.String `tfsdk:"certificate_pem"`
	ChainPEM       types.String `tfsdk:"chain_pem"`
}

func (e *privateKeyEphemeral) Metadata(_ context.Context, req ephemeral.MetadataRequest, resp *ephemeral.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_certificate_private_key"
}

func (e *privateKeyEphemeral) Schema(_ context.Context, _ ephemeral.SchemaRequest, resp *ephemeral.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Reads the private key of a certificate without storing it in the plan or state, together with the certificate that it belongs to. " +
			"Every read is in cert-herder's audit log, and Terraform reads for each plan and each apply. The provider's API key needs the role `admin`, " +
			"or `consumer` for the consumer that owns the certificate.",
		Attributes: map[string]schema.Attribute{
			"certificate_id": schema.StringAttribute{Required: true, Validators: []validator.String{uuidText}, MarkdownDescription: "ID of the certificate."},
			"version_id": schema.StringAttribute{
				Optional: true, Computed: true, Validators: []validator.String{uuidText}, MarkdownDescription: "ID of the version. Default: the current one.",
			},
			"private_key_pem": schema.StringAttribute{Computed: true, Sensitive: true, MarkdownDescription: "The private key in PEM."},
			"certificate_pem": schema.StringAttribute{Computed: true, MarkdownDescription: "The certificate in PEM."},
			"chain_pem":       schema.StringAttribute{Computed: true, MarkdownDescription: "Intermediate certificates in PEM."},
		},
	}
}

func (e *privateKeyEphemeral) Configure(_ context.Context, req ephemeral.ConfigureRequest, resp *ephemeral.ConfigureResponse) {
	e.client = clientOf(req.ProviderData, &resp.Diagnostics)
}

func (e *privateKeyEphemeral) Open(ctx context.Context, req ephemeral.OpenRequest, resp *ephemeral.OpenResponse) {
	var m privateKeyModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() || !configured(e.client, &resp.Diagnostics) {
		return
	}
	// First the version, and then the key for its ID: with "current" twice, a renewal in between would give a
	// key that does not fit.
	id := m.CertificateID.ValueString()
	v, _, err := e.client.CertificatesAPI.GetCertificateVersion(ctx, id, cmp.Or(m.VersionID.ValueString(), "current")).Execute()
	if err != nil {
		resp.Diagnostics.Append(failure("read the certificate's version", err))
		return
	}
	key, _, err := e.client.CertificatesAPI.GetCertificatePrivateKey(ctx, id, v.Id).Execute()
	if err != nil {
		resp.Diagnostics.Append(failure("read the private key", err))
		return
	}
	m.VersionID, m.PrivateKeyPEM = types.StringValue(v.Id), types.StringValue(key)
	m.CertificatePEM, m.ChainPEM = text(v.CertificatePem), text(v.ChainPem)
	resp.Diagnostics.Append(resp.Result.Set(ctx, &m)...)
}

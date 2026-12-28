package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/objectvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/objectplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	certherder "github.com/bab3l/go-cert-herder"
)

type issuerModel struct {
	ID           types.String   `tfsdk:"id"`
	Name         types.String   `tfsdk:"name"`
	Type         types.String   `tfsdk:"type"`
	ACME         *acmeModel     `tfsdk:"acme"`
	Builtin      *builtinModel  `tfsdk:"builtin"`
	VaultPKI     *vaultPKIModel `tfsdk:"vault_pki"`
	ForceDestroy types.Bool     `tfsdk:"force_destroy"`
}

type acmeModel struct {
	DirectoryURL     types.String `tfsdk:"directory_url"`
	ContactEmail     types.String `tfsdk:"contact_email"`
	EABKeyID         types.String `tfsdk:"eab_key_id"`
	EABHMACWO        types.String `tfsdk:"eab_hmac_wo"`
	EABHMACWOVersion types.Int64  `tfsdk:"eab_hmac_wo_version"`
}

type builtinModel struct {
	CRLBaseURL types.String `tfsdk:"crl_base_url"`
}

type vaultPKIModel struct {
	Address   types.String    `tfsdk:"address"`
	Namespace types.String    `tfsdk:"namespace"`
	Mount     types.String    `tfsdk:"mount"`
	Role      types.String    `tfsdk:"role"`
	CAPEM     types.String    `tfsdk:"ca_pem"`
	Auth      *vaultAuthModel `tfsdk:"auth"`
}

// issuerTypeAttribute is the attribute for issuers of one type. An issuer cannot change its type.
func issuerTypeAttribute(text string, attributes map[string]schema.Attribute) schema.SingleNestedAttribute {
	const why = "An issuer cannot change its type."
	return schema.SingleNestedAttribute{
		Optional: true, MarkdownDescription: text + " Exactly one of `acme`, `builtin` and `vault_pki` is required, and changing which replaces the issuer.",
		Attributes: attributes,
		Validators: []validator.Object{objectvalidator.ExactlyOneOf(path.MatchRoot("acme"), path.MatchRoot("builtin"), path.MatchRoot("vault_pki"))},
		PlanModifiers: []planmodifier.Object{objectplanmodifier.RequiresReplaceIf(
			func(_ context.Context, req planmodifier.ObjectRequest, resp *objectplanmodifier.RequiresReplaceIfFuncResponse) {
				resp.RequiresReplace = req.StateValue.IsNull() != req.PlanValue.IsNull()
			}, why, why)},
	}
}

func forceDestroyAttribute(text string) schema.BoolAttribute {
	return schema.BoolAttribute{
		Optional:            true,
		MarkdownDescription: text + " Terraform uses the value from the last apply, so set it to `true` and apply before destroying. Default: `false`.",
	}
}

var issuers = &object[issuerModel, certherder.Issuer]{
	name: "issuer", title: "issuer",
	schema: func(context.Context) schema.Schema {
		acme := map[string]schema.Attribute{
			"directory_url": schema.StringAttribute{Required: true, Validators: []validator.String{notEmpty}, MarkdownDescription: "Directory URL of the CA."},
			"contact_email": schema.StringAttribute{Optional: true, Validators: []validator.String{notEmpty}, MarkdownDescription: "Contact address for the CA account."},
			"eab_key_id": schema.StringAttribute{
				Optional: true, Validators: []validator.String{notEmpty},
				MarkdownDescription: "Key ID for external account binding, which some CAs require. Needs `eab_hmac_wo` too.",
			},
		}
		secretAttributes(acme, "eab_hmac_wo", "HMAC key for external account binding.")
		pki := vaultServerAttributes()
		pki["mount"] = schema.StringAttribute{
			Optional: true, Computed: true, Default: stringdefault.StaticString("pki"), Validators: []validator.String{notEmpty},
			MarkdownDescription: "Mount of the PKI engine. Default: `pki`.",
		}
		pki["role"] = schema.StringAttribute{
			Required: true, Validators: []validator.String{notEmpty},
			MarkdownDescription: "Role that signs. Set `use_csr_common_name` and `use_csr_sans` to `false` on it.",
		}
		return schema.Schema{
			MarkdownDescription: "A CA that signs certificates: a public one with ACME, cert-herder itself, or HashiCorp Vault. " +
				"The CAs of a `builtin` issuer are `certherder_authority` resources.",
			Attributes: map[string]schema.Attribute{
				"id":   idAttribute(),
				"name": nameAttribute("Unique name."),
				"type": schema.StringAttribute{
					Computed: true, MarkdownDescription: "`acme`, `builtin` or `vault_pki`.",
					PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				},
				"acme": issuerTypeAttribute("A CA with ACME. After a change of `directory_url` the server forgets the secret, and the provider sends it again.", acme),
				"builtin": issuerTypeAttribute("A CA inside cert-herder. Write `{}` if it needs no settings.", map[string]schema.Attribute{
					"crl_base_url": schema.StringAttribute{
						Optional: true, Validators: []validator.String{notEmpty},
						MarkdownDescription: "Start of the addresses of revocation lists, if not the server's public URL. Plain HTTP is normal here.",
					},
				}),
				"vault_pki": issuerTypeAttribute("The PKI engine of HashiCorp Vault or OpenBao. After a change of `address`, `namespace` or `auth` the server forgets the "+
					"secret, and the provider sends it again.", pki),
				"force_destroy": forceDestroyAttribute("Delete the issuer even if certificates that it signed are still valid. " +
					"cert-herder cannot revoke them any more after that."),
			},
		}
	},
	create: func(ctx context.Context, c *certherder.Client, plan, config *issuerModel) (*certherder.Issuer, error) {
		kind, settings := plan.config()
		secrets := config.secrets(&issuerModel{})
		o, _, err := c.IssuersAPI.CreateIssuer(ctx).IdempotencyKey(certherder.NewIdempotencyKey()).IssuerInput(certherder.IssuerInput{
			Name: plan.Name.ValueString(), Type: kind, Config: settings, Secrets: secrets,
		}).Execute()
		return o, err
	},
	update: func(ctx context.Context, c *certherder.Client, plan, config, state *issuerModel, revision *int64) (*certherder.Issuer, error) {
		_, settings := plan.config()
		o, _, err := c.IssuersAPI.PatchIssuer(ctx, plan.ID.ValueString()).IssuerPatch(certherder.IssuerPatch{
			Name: sent(plan.Name), Config: settings, Secrets: config.secrets(state), Revision: revision,
		}).Execute()
		return o, err
	},
	read: func(ctx context.Context, c *certherder.Client, m *issuerModel) (*certherder.Issuer, error) {
		return getIssuer(ctx, c, m.ID.ValueString())
	},
	remove: func(ctx context.Context, c *certherder.Client, m *issuerModel) error {
		_, err := c.IssuersAPI.DeleteIssuer(ctx, m.ID.ValueString()).Force(m.ForceDestroy.ValueBool()).Execute()
		return err
	},
	set:      (*issuerModel).set,
	revision: func(o *certherder.Issuer) int64 { return o.Revision },
	lookup: lookup[certherder.Issuer]{
		name: "name", hidden: []string{"force_destroy"},
		id: func(o *certherder.Issuer) string { return o.Id },
		find: byID(getIssuer, func(ctx context.Context, c *certherder.Client, q map[string]string) ([]certherder.Issuer, error) {
			return certherder.ListAll(c.IssuersAPI.ListIssuers(ctx).Name(q["name"]))
		}),
	},
}

func getIssuer(ctx context.Context, c *certherder.Client, id string) (*certherder.Issuer, error) {
	o, _, err := c.IssuersAPI.GetIssuer(ctx, id).Execute()
	return o, err
}

// config returns the settings with every field of the type, because an update keeps those not sent.
func (m *issuerModel) config() (certherder.IssuerType, *certherder.IssuerConfig) {
	switch {
	case m.ACME != nil:
		return certherder.ISSUERTYPE_ACME, &certherder.IssuerConfig{
			DirectoryUrl: sent(m.ACME.DirectoryURL), ContactEmail: sent(m.ACME.ContactEmail), EabKeyId: sent(m.ACME.EABKeyID),
		}
	case m.VaultPKI != nil:
		v := m.VaultPKI
		return certherder.ISSUERTYPE_VAULT_PKI, &certherder.IssuerConfig{
			Address: sent(v.Address), Namespace: sent(v.Namespace), Mount: sent(v.Mount), Role: sent(v.Role), CaPem: sent(v.CAPEM), Auth: v.Auth.api(),
		}
	case m.Builtin != nil:
		return certherder.ISSUERTYPE_BUILTIN, &certherder.IssuerConfig{CrlBaseUrl: sent(m.Builtin.CRLBaseURL)}
	}
	return "", &certherder.IssuerConfig{}
}

// secrets returns what to send. m is the configuration.
func (m *issuerModel) secrets(state *issuerModel) *certherder.IssuerSecrets {
	out := &certherder.IssuerSecrets{}
	switch {
	case m.ACME != nil:
		old := state.ACME
		if old == nil {
			old = &acmeModel{}
		}
		out.EabHmac = secretUpdate(m.ACME.EABHMACWO, m.ACME.EABHMACWOVersion, old.EABHMACWOVersion, !m.ACME.DirectoryURL.Equal(old.DirectoryURL))
		if m.ACME.EABKeyID.IsNull() && m.ACME.EABHMACWO.IsNull() {
			out.EabHmac.Set(nil) // one without the other is refused, and an imported issuer has no version
		}
	case m.VaultPKI != nil:
		v, old := m.VaultPKI, state.VaultPKI
		if old == nil {
			old = &vaultPKIModel{}
		}
		dropped := old.Auth != nil && (!v.Address.Equal(old.Address) || !v.Namespace.Equal(old.Namespace) || !v.Auth.Method.Equal(old.Auth.Method) ||
			!v.Auth.Mount.Equal(old.Auth.Mount) || !v.Auth.RoleID.Equal(old.Auth.RoleID))
		out.Token, out.SecretId = v.Auth.secrets(old.Auth, dropped)
	}
	return out
}

func (m *issuerModel) set(o *certherder.Issuer) {
	m.ID, m.Name, m.Type = types.StringValue(o.Id), types.StringValue(o.Name), text(&o.Type)
	before := *m
	m.ACME, m.Builtin, m.VaultPKI = nil, nil, nil
	switch o.Type {
	case certherder.ISSUERTYPE_ACME:
		m.ACME = &acmeModel{DirectoryURL: text(o.Config.DirectoryUrl), ContactEmail: text(o.Config.ContactEmail), EABKeyID: text(o.Config.EabKeyId)}
		if before.ACME != nil {
			m.ACME.EABHMACWOVersion = before.ACME.EABHMACWOVersion
		}
	case certherder.ISSUERTYPE_BUILTIN:
		m.Builtin = &builtinModel{CRLBaseURL: text(o.Config.CrlBaseUrl)}
	case certherder.ISSUERTYPE_VAULT_PKI:
		var auth *vaultAuthModel
		if before.VaultPKI != nil {
			auth = before.VaultPKI.Auth
		}
		m.VaultPKI = &vaultPKIModel{
			Address: text(o.Config.Address), Namespace: text(o.Config.Namespace), Mount: text(o.Config.Mount), Role: text(o.Config.Role),
			CAPEM: text(o.Config.CaPem), Auth: auth.set(o.Config.Auth),
		}
	}
}

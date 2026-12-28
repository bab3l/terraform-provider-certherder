package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"

	certherder "github.com/bab3l/go-cert-herder"
)

// vaultAuthModel is the login to Vault, for destinations and for issuers of the type vault_pki.
type vaultAuthModel struct {
	Method            types.String `tfsdk:"method"`
	Mount             types.String `tfsdk:"mount"`
	RoleID            types.String `tfsdk:"role_id"`
	SecretIDWO        types.String `tfsdk:"secret_id_wo"`
	SecretIDWOVersion types.Int64  `tfsdk:"secret_id_wo_version"`
	TokenWO           types.String `tfsdk:"token_wo"`
	TokenWOVersion    types.Int64  `tfsdk:"token_wo_version"`
}

// secretAttributes returns the pair of attributes for a write-only secret.
func secretAttributes(attributes map[string]schema.Attribute, name, description string) {
	version := name + "_version"
	attributes[name] = schema.StringAttribute{
		Optional: true, WriteOnly: true, Sensitive: true, MarkdownDescription: description + " It is never stored in the plan or state.",
		Validators: []validator.String{notEmptySecret, stringvalidator.AlsoRequires(path.MatchRelative().AtParent().AtName(version))},
	}
	attributes[version] = schema.Int64Attribute{
		Optional: true, Validators: []validator.Int64{int64validator.AlsoRequires(path.MatchRelative().AtParent().AtName(name))},
		MarkdownDescription: "Version of `" + name + "`. Change it to send the secret again.",
	}
}

func vaultAuthAttribute() schema.SingleNestedAttribute {
	attributes := map[string]schema.Attribute{
		"method": schema.StringAttribute{
			Required: true, Validators: []validator.String{stringvalidator.OneOf("approle", "token")},
			MarkdownDescription: "`approle`, with `role_id` and `secret_id_wo`, or `token`, with `token_wo`.",
		},
		"mount": schema.StringAttribute{
			Optional: true, Validators: []validator.String{notEmpty}, MarkdownDescription: "For `approle`: where it is mounted, if not at `approle`.",
		},
		"role_id": schema.StringAttribute{
			Optional: true, Validators: []validator.String{notEmpty}, MarkdownDescription: "For `approle`: the role ID.",
		},
	}
	secretAttributes(attributes, "secret_id_wo", "For `approle`: the secret ID.")
	secretAttributes(attributes, "token_wo", "For `token`: the token. Nothing replaces it when it expires, so prefer `approle`.")
	return schema.SingleNestedAttribute{
		Required: true, MarkdownDescription: "How to log in.", Attributes: attributes, Validators: []validator.Object{vaultAuthRules{}},
	}
}

// vaultAuthRules refuses settings of the other method.
type vaultAuthRules struct{}

func (vaultAuthRules) Description(context.Context) string {
	return "must have only the settings of its method"
}

func (v vaultAuthRules) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (vaultAuthRules) ValidateObject(ctx context.Context, req validator.ObjectRequest, resp *validator.ObjectResponse) {
	var m vaultAuthModel
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	resp.Diagnostics.Append(req.ConfigValue.As(ctx, &m, basetypes.ObjectAsOptions{})...)
	other := map[string]bool{}
	switch m.Method.ValueString() {
	case "approle":
		other["token_wo"] = !m.TokenWO.IsNull()
		if m.RoleID.IsNull() {
			resp.Diagnostics.AddAttributeError(req.Path.AtName("role_id"), "Missing role ID", "The method approle needs role_id.")
		}
	case "token":
		other["mount"], other["role_id"], other["secret_id_wo"] = !m.Mount.IsNull(), !m.RoleID.IsNull(), !m.SecretIDWO.IsNull()
	}
	for name, given := range other {
		if given {
			resp.Diagnostics.AddAttributeError(req.Path.AtName(name), "Setting of another method", name+" cannot be used with the method "+m.Method.ValueString()+".")
		}
	}
}

func (m *vaultAuthModel) api() *certherder.VaultAuth {
	return &certherder.VaultAuth{Method: enum[certherder.VaultAuthMethod](m.Method), Mount: sent(m.Mount), RoleId: sent(m.RoleID)}
}

func (m *vaultAuthModel) set(a *certherder.VaultAuth) *vaultAuthModel {
	if a == nil {
		a = &certherder.VaultAuth{}
	}
	out := &vaultAuthModel{Method: text(a.Method), Mount: text(a.Mount), RoleID: text(a.RoleId)}
	if m != nil {
		out.SecretIDWOVersion, out.TokenWOVersion = m.SecretIDWOVersion, m.TokenWOVersion
	}
	return out
}

// secrets returns what to send. m is the configuration, and before the state, which is nil for a new object.
// dropped is whether the server forgets the stored secrets with this update.
func (m *vaultAuthModel) secrets(before *vaultAuthModel, dropped bool) (token, secretID certherder.NullableString) {
	if before == nil {
		before = &vaultAuthModel{}
	}
	return secretUpdate(m.TokenWO, m.TokenWOVersion, before.TokenWOVersion, dropped),
		secretUpdate(m.SecretIDWO, m.SecretIDWOVersion, before.SecretIDWOVersion, dropped)
}

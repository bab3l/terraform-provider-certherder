package provider

import (
	"context"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	certherder "github.com/bab3l/go-cert-herder"
)

type credentialModel struct {
	ID              types.String `tfsdk:"id"`
	Name            types.String `tfsdk:"name"`
	Role            types.String `tfsdk:"role"`
	ConsumerID      types.String `tfsdk:"consumer_id"`
	ExpiresAt       types.String `tfsdk:"expires_at"`
	KeyID           types.String `tfsdk:"key_id"`
	SecretWO        types.String `tfsdk:"secret_wo"`
	SecretWOVersion types.Int64  `tfsdk:"secret_wo_version"`
	DeleteOnDestroy types.Bool   `tfsdk:"delete_on_destroy"`
}

var credentialSecret = secretText{regexp.MustCompile(`^[A-Za-z0-9_-]{43,64}$`), "must have 43 to 64 characters, which can be letters, digits, _ and -"}

var credentials = &object[credentialModel, certherder.Credential]{
	name: "credential", title: "API key",
	schema: func(context.Context) schema.Schema {
		const (
			otherTime    = "Another time replaces the API key."
			otherVersion = "Another version replaces the API key, unless it was just imported."
		)
		replace := []planmodifier.String{stringplanmodifier.RequiresReplace()}
		return schema.Schema{
			MarkdownDescription: "An API key. It is `ch_<key_id>.<secret>`, and you choose the secret, so that it never has to be in the state. " +
				"An API key cannot be changed: every change makes a new one and revokes the old one. " +
				"Destroying it revokes it at once. The server keeps the revoked key in its list, unless `delete_on_destroy` is `true`.\n\n" +
				"With an ephemeral password, as in the example, the secret exists only during the apply that creates the key. If that apply fails before the key is stored, " +
				"change the version to make a new key: the next apply has another password.",
			Attributes: map[string]schema.Attribute{
				"id": idAttribute(),
				"name": schema.StringAttribute{
					Required: true, Validators: []validator.String{notEmpty}, PlanModifiers: replace, MarkdownDescription: "Name for people. It need not be unique.",
				},
				"role": schema.StringAttribute{
					Required: true, PlanModifiers: replace, Validators: []validator.String{stringvalidator.OneOf("admin", "operator", "viewer", "consumer")},
					MarkdownDescription: "`admin`, `operator`, `viewer` or `consumer`.",
				},
				"consumer_id": schema.StringAttribute{
					Optional: true, PlanModifiers: replace, Validators: []validator.String{uuidText},
					MarkdownDescription: "ID of the consumer whose certificates the key can read. Required for the role `consumer`, and only allowed there.",
				},
				"expires_at": schema.StringAttribute{
					Required: true, Validators: []validator.String{timeText{}}, MarkdownDescription: "When the key expires, such as `2027-12-31T00:00:00Z`.",
					PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplaceIf(
						func(_ context.Context, req planmodifier.StringRequest, resp *stringplanmodifier.RequiresReplaceIfFuncResponse) {
							old, planned := timeOf(req.StateValue), timeOf(req.PlanValue)
							resp.RequiresReplace = old == nil || planned == nil || !old.Equal(*planned)
						}, otherTime, otherTime)},
				},
				"key_id": schema.StringAttribute{
					Computed: true, MarkdownDescription: "Public part of the key.",
					PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				},
				"secret_wo": schema.StringAttribute{
					Required: true, WriteOnly: true, Sensitive: true, Validators: []validator.String{credentialSecret},
					MarkdownDescription: "The secret part of the key: 43 to 64 characters from `A-Z`, `a-z`, `0-9`, `_` and `-`, from a random generator. " +
						"It is never stored in the plan or state.",
				},
				"secret_wo_version": schema.Int64Attribute{
					Required: true, MarkdownDescription: "Version of `secret_wo`. Change it to replace the key by one with another secret.",
					PlanModifiers: []planmodifier.Int64{int64planmodifier.RequiresReplaceIf(
						func(_ context.Context, req planmodifier.Int64Request, resp *int64planmodifier.RequiresReplaceIfFuncResponse) {
							resp.RequiresReplace = !req.StateValue.IsNull()
						}, otherVersion, otherVersion)},
				},
				"delete_on_destroy": schema.BoolAttribute{
					Optional: true, MarkdownDescription: "Remove the key from the server's list too when it is destroyed or replaced. The audit log keeps its events. " +
						"The server does not delete a consumer while the list has a key of it, even a revoked one, so set this to destroy both. " +
						"Terraform uses the value from the last apply. Default: `false`.",
				},
			},
		}
	},
	create: func(ctx context.Context, c *certherder.Client, plan, config *credentialModel) (*certherder.Credential, error) {
		o, _, err := c.CredentialsAPI.CreateCredential(ctx).IdempotencyKey(certherder.NewIdempotencyKey()).CredentialInput(certherder.CredentialInput{
			Name:       plan.Name.ValueString(),
			Role:       certherder.Role(plan.Role.ValueString()),
			ConsumerId: plan.ConsumerID.ValueStringPointer(),
			ExpiresAt:  *timeOf(plan.ExpiresAt),
			Secret:     config.SecretWO.ValueStringPointer(),
		}).Execute()
		if err != nil {
			return nil, err
		}
		return &certherder.Credential{Id: o.Id, Name: o.Name, Role: o.Role, ConsumerId: o.ConsumerId, ExpiresAt: o.ExpiresAt, KeyId: o.KeyId}, nil
	},
	// Only for delete_on_destroy, the version of an imported key's secret, or the same time written in another way.
	update: func(ctx context.Context, c *certherder.Client, plan, _, _ *credentialModel, _ *int64) (*certherder.Credential, error) {
		return getCredential(ctx, c, plan.ID.ValueString())
	},
	read: func(ctx context.Context, c *certherder.Client, m *credentialModel) (*certherder.Credential, error) {
		return getCredential(ctx, c, m.ID.ValueString())
	},
	remove: func(ctx context.Context, c *certherder.Client, m *credentialModel) error {
		if m.DeleteOnDestroy.ValueBool() {
			_, err := c.CredentialsAPI.DeleteCredential(ctx, m.ID.ValueString()).Execute()
			return err
		}
		_, err := c.CredentialsAPI.RevokeCredential(ctx, m.ID.ValueString()).Execute()
		return err
	},
	set: func(m *credentialModel, o *certherder.Credential) {
		m.ID, m.Name, m.Role, m.KeyID = types.StringValue(o.Id), types.StringValue(o.Name), text(&o.Role), types.StringValue(o.KeyId)
		m.ConsumerID, m.ExpiresAt = text(o.ConsumerId), sameTime(m.ExpiresAt, &o.ExpiresAt)
	},
	lookup: lookup[certherder.Credential]{
		name: "name", hidden: []string{"delete_on_destroy"},
		id: func(o *certherder.Credential) string { return o.Id },
		find: byID(getCredential, func(ctx context.Context, c *certherder.Client, q map[string]string) ([]certherder.Credential, error) {
			var out []certherder.Credential
			for o, err := range certherder.All(c.CredentialsAPI.ListCredentials(ctx).Name(q["name"])) {
				if err != nil {
					return nil, err
				}
				if o.RevokedAt == nil {
					out = append(out, o)
				}
			}
			return out, nil
		}),
	},
}

// getCredential searches the list, because the server cannot return a single API key. A revoked one counts as
// deleted.
func getCredential(ctx context.Context, c *certherder.Client, id string) (*certherder.Credential, error) {
	for o, err := range certherder.All(c.CredentialsAPI.ListCredentials(ctx)) {
		if err != nil {
			return nil, err
		}
		if o.Id == id && o.RevokedAt == nil {
			return &o, nil
		}
	}
	return nil, errGone
}

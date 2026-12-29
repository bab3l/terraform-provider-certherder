package provider

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	certherder "github.com/bab3l/go-cert-herder"
)

type authorityModel struct {
	ID                     types.String `tfsdk:"id"`
	IssuerID               types.String `tfsdk:"issuer_id"`
	Method                 types.String `tfsdk:"method"`
	CommonName             types.String `tfsdk:"common_name"`
	Organization           types.String `tfsdk:"organization"`
	Country                types.String `tfsdk:"country"`
	KeyType                types.String `tfsdk:"key_type"`
	LifetimeSeconds        types.Int64  `tfsdk:"lifetime_seconds"`
	RootLifetimeSeconds    types.Int64  `tfsdk:"root_lifetime_seconds"`
	SameRootAs             types.String `tfsdk:"same_root_as"`
	PermittedDNSNames      types.Set    `tfsdk:"permitted_dns_names"`
	ClientOnly             types.Bool   `tfsdk:"client_only"`
	SignedCertificatePEM   types.String `tfsdk:"signed_certificate_pem"`
	PrivateKeyPEMWO        types.String `tfsdk:"private_key_pem_wo"`
	PrivateKeyPEMWOVersion types.Int64  `tfsdk:"private_key_pem_wo_version"`
	Activate               types.Bool   `tfsdk:"activate"`
	ForceDestroy           types.Bool   `tfsdk:"force_destroy"`

	State          types.String `tfsdk:"state"`
	CSRPEM         types.String `tfsdk:"csr_pem"`
	CertificatePEM types.String `tfsdk:"certificate_pem"`
	ChainPEM       types.String `tfsdk:"chain_pem"`
	NotBefore      types.String `tfsdk:"not_before"`
	NotAfter       types.String `tfsdk:"not_after"`
	CRLURL         types.String `tfsdk:"crl_url"`
	RevokedAt      types.String `tfsdk:"revoked_at"`
}

// authorities is the object part. What a change of the configuration means is in [authorityResource].
var authorities = &object[authorityModel, certherder.Authority]{
	name: "authority", title: "CA",
	schema: authoritySchema,
	create: func(ctx context.Context, c *certherder.Client, key string, plan, config *authorityModel) (*certherder.Authority, error) {
		in := certherder.AuthorityInput{Method: certherder.AuthorityMethod(plan.Method.ValueString())}
		if in.Method == certherder.AUTHORITYMETHOD_IMPORT {
			in.CertificatePem, in.PrivateKeyPem = plan.SignedCertificatePEM.ValueStringPointer(), config.PrivateKeyPEMWO.ValueStringPointer()
		} else {
			in.Subject = &certherder.AuthoritySubject{
				CommonName: plan.CommonName.ValueString(), Organization: plan.Organization.ValueStringPointer(), Country: plan.Country.ValueStringPointer(),
			}
			in.KeyType = enum[certherder.AuthorityKeyType](plan.KeyType)
		}
		if in.Method == certherder.AUTHORITYMETHOD_GENERATE {
			in.LifetimeSeconds, in.RootLifetimeSeconds = plan.LifetimeSeconds.ValueInt64Pointer(), plan.RootLifetimeSeconds.ValueInt64Pointer()
			in.SameRootAs, in.ClientOnly = plan.SameRootAs.ValueStringPointer(), plan.ClientOnly.ValueBoolPointer()
			if !plan.PermittedDNSNames.IsNull() {
				in.PermittedDnsNames = list(plan.PermittedDNSNames)
			}
		}
		if in.Method != certherder.AUTHORITYMETHOD_CSR {
			in.Activate = plan.Activate.ValueBoolPointer()
		}
		o, _, err := c.BuiltInCAAPI.CreateAuthority(ctx, plan.IssuerID.ValueString()).AuthorityInput(in).IdempotencyKey(key).Execute()
		if err != nil || in.Method != certherder.AUTHORITYMETHOD_CSR || plan.SignedCertificatePEM.IsNull() {
			return o, err
		}
		plan.ID = types.StringValue(o.Id)
		done, err := finishAuthority(ctx, c, plan, &authorityModel{})
		if done == nil {
			plan.SignedCertificatePEM = types.StringNull()
			done = o
		}
		return done, err
	},
	update: func(ctx context.Context, c *certherder.Client, plan, _, state *authorityModel, _ *int64) (*certherder.Authority, error) {
		return finishAuthority(ctx, c, plan, state)
	},
	read: func(ctx context.Context, c *certherder.Client, m *authorityModel) (*certherder.Authority, error) {
		return getAuthority(ctx, c, m.IssuerID.ValueString(), m.ID.ValueString())
	},
	remove: func(ctx context.Context, c *certherder.Client, m *authorityModel) error {
		_, err := c.BuiltInCAAPI.DeleteAuthority(ctx, m.IssuerID.ValueString(), m.ID.ValueString()).Force(m.ForceDestroy.ValueBool()).Execute()
		if certherder.ErrorCode(err) == certherder.APIERRORCODE_IN_USE {
			err = errors.New(err.Error() + "\n\nA CA is not destroyed while something depends on it. Leave it until its certificates have expired, " +
				"stop managing it with a removed block, or set force_destroy = true and apply, and then destroy it. " +
				"After that, what it signed cannot be revoked, and its key is lost")
		}
		return err
	},
	set:     (*authorityModel).set,
	updated: (*authorityModel).keepFacts,
	warnings: func(o *certherder.Authority) (diags diag.Diagnostics) {
		if o.RevokedAt != nil {
			diags.AddWarning("A CA was revoked", fmt.Sprintf("The CA %s of the issuer %s was revoked at %s. It signs nothing any more, and nothing should trust "+
				"what it signed. If it was the one that signs, add another certherder_authority with activate = true. Then remove this one.",
				o.Id, o.IssuerId, o.RevokedAt.Format(time.RFC3339)))
		}
		return diags
	},
	lookup: lookup[certherder.Authority]{
		how:      "with the given `id`, or else the one that signs now",
		required: []string{"issuer_id"},
		hidden: []string{
			"method", "lifetime_seconds", "root_lifetime_seconds", "same_root_as", "signed_certificate_pem", "activate", "force_destroy",
		},
		id: func(o *certherder.Authority) string { return o.Id },
		parseID: func(s string) (map[string]string, error) {
			issuer, id, ok := strings.Cut(s, "/")
			if !ok || !isUUID(issuer) || !isUUID(id) {
				return nil, errors.New("give the issuer's ID and the CA's, as in ISSUER_ID/CA_ID")
			}
			return map[string]string{"issuer_id": issuer, "id": id}, nil
		},
		find: func(ctx context.Context, c *certherder.Client, q map[string]string) ([]certherder.Authority, error) {
			if id, ok := q["id"]; ok {
				o, err := getAuthority(ctx, c, q["issuer_id"], id)
				if err != nil {
					return nil, err
				}
				return []certherder.Authority{*o}, nil
			}
			all, err := certherder.ListAll(c.BuiltInCAAPI.ListAuthorities(ctx, q["issuer_id"]))
			if err != nil {
				return nil, err
			}
			all = slices.DeleteFunc(all, func(o certherder.Authority) bool { return o.State != certherder.AUTHORITYSTATE_ACTIVE })
			if len(all) == 0 {
				return nil, errors.New("the issuer has no active CA")
			}
			return all, nil
		},
	},
}

func authoritySchema(context.Context) schema.Schema {
	computed := func(text string) schema.StringAttribute {
		return schema.StringAttribute{Computed: true, MarkdownDescription: text}
	}
	subject := func(text string) schema.StringAttribute {
		return schema.StringAttribute{Optional: true, Computed: true, Validators: []validator.String{notEmpty}, MarkdownDescription: text}
	}
	attributes := map[string]schema.Attribute{
		"id": idAttribute(),
		"issuer_id": schema.StringAttribute{
			Required: true, Validators: []validator.String{uuidText}, MarkdownDescription: "ID of an issuer of the type `builtin`. Changing it replaces the CA.",
		},
		"method": schema.StringAttribute{
			Required: true, Validators: []validator.String{stringvalidator.OneOf("generate", "csr", "import")},
			MarkdownDescription: "How to make the CA:\n" +
				"  - `generate`: cert-herder makes the CA, and a root for it unless `same_root_as` is set. Needs `common_name`.\n" +
				"  - `csr`: cert-herder makes a key and a request (`csr_pem`) for an offline root. The CA is `pending` until you set `signed_certificate_pem`. Needs `common_name`.\n" +
				"  - `import`: a CA that exists already. Needs `signed_certificate_pem` and `private_key_pem_wo`.",
		},
		"common_name":  subject("Common name of the CA. For `generate` and `csr`."),
		"organization": subject("Organization in the CA's name. For `generate` and `csr`."),
		"country":      subject("Country in the CA's name, as two capital letters. For `generate` and `csr`."),
		"key_type": schema.StringAttribute{
			Optional: true, Computed: true, Validators: []validator.String{stringvalidator.OneOf("ec256", "ec384")},
			MarkdownDescription: "`ec256` or `ec384`. For `generate` and `csr`, where the default is `ec384`.",
		},
		"lifetime_seconds":      secondsAttribute("How long the CA is valid. For `generate`. Default: 5 years. Changing it replaces the CA, removing it does not."),
		"root_lifetime_seconds": secondsAttribute("How long the new root is valid. For `generate` without `same_root_as`. Default: 20 years. Changing it replaces the CA, removing it does not."),
		"same_root_as": schema.StringAttribute{
			Optional: true, Validators: []validator.String{uuidText},
			MarkdownDescription: "ID of another CA of the issuer whose root signs this one too. For `generate`. cert-herder must still have the root's key. " +
				"Remove this argument together with the other CA's resource, which does not replace this CA.",
		},
		"permitted_dns_names": schema.SetAttribute{
			Optional: true, Computed: true, ElementType: types.StringType,
			Validators:          []validator.Set{setvalidator.SizeAtLeast(1), setvalidator.ValueStringsAre(lowerCase)},
			MarkdownDescription: "The CA can sign only for these domains and names below them, and for no IP addresses. For `generate`.",
		},
		"client_only": schema.BoolAttribute{
			Optional: true, Computed: true, MarkdownDescription: "The CA can sign only client certificates. For `generate`. Default: `false`.",
		},
		"signed_certificate_pem": schema.StringAttribute{
			Optional: true, Validators: []validator.String{notEmpty},
			MarkdownDescription: "PEM text with the CA's certificate, and then the others up to and including the root. Required for `import`. " +
				"For `csr`, add it once the root has signed `csr_pem`. After that, another certificate replaces the CA.",
		},
		"activate": schema.BoolAttribute{
			Optional: true, Computed: true, Default: booldefault.StaticBool(false),
			MarkdownDescription: "Make this the CA that signs, as soon as it has a certificate. The one that signed until then is retired: it signs only revocation lists, and " +
				"its `activate` may stay `true`. **If two CAs of an issuer are activated in one apply, it is chance which one signs in the end.** " +
				"Put `depends_on` with the older one on the newer. `false` does not end an activation; activate another CA for that. Default: `false`.",
		},
		"force_destroy": forceDestroyAttribute("Destroy the CA even if it is active, has unexpired certificates, was imported, or has a root whose key was never exported. " +
			"What it signed cannot be revoked after that."),

		"state":           computed("`pending` (waits for its certificate), `ready` (in the trust bundle), `active` (signs) or `retired`."),
		"csr_pem":         computed("Certificate request for the offline root, while the CA is `pending`."),
		"certificate_pem": computed("The CA's certificate."),
		"chain_pem":       computed("The certificates from its issuer up to and including the root."),
		"not_before":      computed("Start of the CA's validity."),
		"not_after":       computed("When the CA expires."),
		"crl_url":         computed("Address of its revocation list."),
		"revoked_at":      computed("When the CA was revoked. Terraform warns about it at each refresh."),
	}
	secretAttributes(attributes, "private_key_pem_wo", "The CA's private key, in PEM without a password. Required for `import`.")
	version := attributes["private_key_pem_wo_version"].(schema.Int64Attribute)
	version.MarkdownDescription = "Version of `private_key_pem_wo`. Another version replaces the CA, unless it was just imported into Terraform."
	attributes["private_key_pem_wo_version"] = version
	return schema.Schema{
		MarkdownDescription: "A CA inside cert-herder, for an issuer of the type `builtin`. A CA cannot be changed, so other settings than `activate`, " +
			"`signed_certificate_pem` for `csr`, and `force_destroy` replace it.\n\n" +
			"**Destroying:** the server refuses to delete a CA that is still of use, and so does Terraform, unless `force_destroy` is `true`. " +
			"A CA that `generate` made with a new root counts as of use until the root's key was exported or deleted.",
		Attributes: attributes,
	}
}

func getAuthority(ctx context.Context, c *certherder.Client, issuer, id string) (*certherder.Authority, error) {
	o, _, err := c.BuiltInCAAPI.GetAuthority(ctx, issuer, id).Execute()
	return o, err
}

const retired = string(certherder.AUTHORITYSTATE_RETIRED)

// finishAuthority gives a pending CA its certificate, and activates it, as far as plan asks for it and state
// does not have it. It returns no CA if nothing was done.
func finishAuthority(ctx context.Context, c *certherder.Client, plan, state *authorityModel) (*certherder.Authority, error) {
	issuer, id := plan.IssuerID.ValueString(), plan.ID.ValueString()
	o, err := getAuthority(ctx, c, issuer, id)
	if err != nil {
		return nil, err
	}
	// A retired CA stays retired, about which ModifyPlan warns.
	activate := plan.Activate.ValueBool() && !state.Activate.ValueBool() && state.State.ValueString() != retired
	if signed := plan.SignedCertificatePEM.ValueString(); signed != "" && state.SignedCertificatePEM.IsNull() {
		if o.State == certherder.AUTHORITYSTATE_PENDING {
			o, _, err = c.BuiltInCAAPI.CompleteAuthority(ctx, issuer, id).AuthorityCertificateInput(certherder.AuthorityCertificateInput{CertificatePem: signed}).Execute()
			if err != nil {
				return nil, err
			}
			activate = plan.Activate.ValueBool() // it was not possible until now
		} else if !bytes.Equal(blocks(signed)[0], blocks(o.GetCertificatePem())[0]) {
			return nil, errors.New("signed_certificate_pem is not the certificate that this CA has already")
		}
	}
	if activate && o.State != certherder.AUTHORITYSTATE_PENDING && o.State != certherder.AUTHORITYSTATE_ACTIVE {
		active, _, err := c.BuiltInCAAPI.ActivateAuthority(ctx, issuer, id).Execute()
		if err != nil {
			plan.Activate = types.BoolValue(false)
			return o, err
		}
		o = active
	}
	return o, nil
}

// blocks returns the content of each PEM block, and at least one, which is nil if there is none.
func blocks(text string) [][]byte {
	var out [][]byte
	for rest := []byte(text); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		out = append(out, b.Bytes)
	}
	if out == nil {
		return [][]byte{nil}
	}
	return out
}

func samePEM(a, b string) bool { return slices.EqualFunc(blocks(a), blocks(b), bytes.Equal) }

func (m *authorityModel) set(o *certherder.Authority) {
	m.ID, m.IssuerID = types.StringValue(o.Id), types.StringValue(o.IssuerId)
	m.State, m.CSRPEM = text(&o.State), text(o.CsrPem)
	m.CertificatePEM, m.ChainPEM, m.CRLURL = text(o.CertificatePem), text(o.ChainPem), text(o.CrlUrl)
	m.NotBefore, m.NotAfter = sameTime(m.NotBefore, o.NotBefore), sameTime(m.NotAfter, o.NotAfter)
	m.RevokedAt = sameTime(m.RevokedAt, o.RevokedAt)
	m.PermittedDNSNames = setOf(types.SetNull(types.StringType), o.PermittedDnsNames)
	m.ClientOnly = types.BoolValue(o.ClientOnly)
	switch {
	case o.State == certherder.AUTHORITYSTATE_READY:
		m.Activate = types.BoolValue(false) // still to be done, if wanted
	case m.Activate.IsNull():
		m.Activate = types.BoolValue(o.State == certherder.AUTHORITYSTATE_ACTIVE)
	}

	name, key := identity(o)
	m.KeyType = key
	if m.CommonName.ValueString() != "" {
		return // an offline root can sign another name than the one asked for
	}
	first := func(values []string) types.String {
		if len(values) == 0 {
			return types.StringNull()
		}
		return text(&values[0])
	}
	m.CommonName, m.Organization, m.Country = text(&name.CommonName), first(name.Organization), first(name.Country)
}

// identity reads the name and the type of the key from the CA's certificate or request.
func identity(o *certherder.Authority) (name pkix.Name, keyType types.String) {
	var public any
	if cert, err := x509.ParseCertificate(blocks(o.GetCertificatePem())[0]); err == nil {
		name, public = cert.Subject, cert.PublicKey
	} else if csr, err := x509.ParseCertificateRequest(blocks(o.GetCsrPem())[0]); err == nil {
		name, public = csr.Subject, csr.PublicKey
	}
	if key, ok := public.(*ecdsa.PublicKey); ok {
		switch key.Curve.Params().BitSize {
		case 256:
			return name, types.StringValue("ec256")
		case 384:
			return name, types.StringValue("ec384")
		}
	}
	return name, types.StringNull()
}

// facts are the computed attributes that change without Terraform, or while it finishes the CA.
func (m *authorityModel) facts() []*types.String {
	return []*types.String{&m.State, &m.CSRPEM, &m.CertificatePEM, &m.ChainPEM, &m.NotBefore, &m.NotAfter, &m.CRLURL, &m.RevokedAt}
}

// keepFacts puts the planned facts in the new state. Meanwhile another CA may have been activated, for
// example, and Terraform does not accept other values than the planned ones. The next refresh reads them.
func (m *authorityModel) keepFacts(state *authorityModel) {
	for i, planned := range m.facts() {
		if !planned.IsUnknown() {
			*state.facts()[i] = *planned
		}
	}
}

func newAuthorityResource() resource.Resource {
	return &authorityResource{objectResource[authorityModel, certherder.Authority]{object: authorities}}
}

// authorityResource adds the rules for changes, which depend on the method.
type authorityResource struct {
	objectResource[authorityModel, certherder.Authority]
}

var (
	_ resource.ResourceWithValidateConfig = (*authorityResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*authorityResource)(nil)
)

func (r *authorityResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var m authorityModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	method := m.Method.ValueString()
	if resp.Diagnostics.HasError() || method == "" {
		return
	}
	for _, a := range []struct {
		name     string
		value    attr.Value
		methods  string
		required bool
	}{
		{"common_name", m.CommonName, "generate csr", true},
		{"organization", m.Organization, "generate csr", false},
		{"country", m.Country, "generate csr", false},
		{"key_type", m.KeyType, "generate csr", false},
		{"lifetime_seconds", m.LifetimeSeconds, "generate", false},
		{"root_lifetime_seconds", m.RootLifetimeSeconds, "generate", false},
		{"same_root_as", m.SameRootAs, "generate", false},
		{"permitted_dns_names", m.PermittedDNSNames, "generate", false},
		{"client_only", m.ClientOnly, "generate", false},
		{"signed_certificate_pem", m.SignedCertificatePEM, "csr import", method == "import"},
		{"private_key_pem_wo", m.PrivateKeyPEMWO, "import", true},
	} {
		applies := strings.Contains(a.methods, method)
		switch {
		case applies && a.required && a.value.IsNull():
			resp.Diagnostics.AddAttributeError(path.Root(a.name), "Missing setting", "The method "+method+" needs "+a.name+".")
		case !applies && !a.value.IsNull():
			resp.Diagnostics.AddAttributeError(path.Root(a.name), "Setting of another method", a.name+" cannot be used with the method "+method+".")
		}
	}
	if !m.SameRootAs.IsNull() && !m.RootLifetimeSeconds.IsNull() {
		resp.Diagnostics.AddAttributeError(path.Root("root_lifetime_seconds"), "No new root", "root_lifetime_seconds cannot be used with same_root_as.")
	}
}

func (r *authorityResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var plan, config authorityModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	var state *authorityModel
	if !req.State.Raw.IsNull() {
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	}
	imported := getPrivate[bool](ctx, req.Private, importedKey, &resp.Diagnostics) != nil
	if resp.Diagnostics.HasError() {
		return
	}
	completing := state != nil && state.State.ValueString() == "pending" && !plan.SignedCertificatePEM.IsNull()
	plan.fillIn(&config, state, completing)
	if state != nil {
		activating := plan.Activate.IsUnknown() || plan.Activate.ValueBool() && !state.Activate.ValueBool()
		if activating && state.State.ValueString() == retired {
			activating = false
			resp.Diagnostics.AddAttributeWarning(path.Root("activate"), "A retired CA cannot be activated",
				"This CA is retired, and stays so: activate does nothing for it. Another CA signs.")
		}
		for i, planned := range plan.facts() {
			*planned = *state.facts()[i]
			if completing || activating && planned == &plan.State {
				*planned = types.StringUnknown()
			}
		}
		for _, name := range plan.replacing(state, imported) {
			resp.RequiresReplace.Append(path.Root(name))
		}
	}
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

// fillIn plans the attributes that the configuration leaves out. The method decides whether they have a
// default or follow from the CA's certificate.
func (m *authorityModel) fillIn(config, state *authorityModel, completing bool) {
	method := m.Method.ValueString()
	chosen := method == "generate" || method == "csr"
	from := state
	if from == nil {
		from = &authorityModel{
			CommonName: types.StringUnknown(), Organization: types.StringUnknown(), Country: types.StringUnknown(), KeyType: types.StringUnknown(),
			PermittedDNSNames: types.SetUnknown(types.StringType), ClientOnly: types.BoolUnknown(),
		}
	}
	keyType := types.StringValue("ec384")
	if state != nil && !state.KeyType.IsNull() {
		keyType = state.KeyType // the default is for new CAs
	}
	for _, a := range []struct {
		planned           *types.String
		config, otherwise types.String
		standard          types.String
	}{
		{&m.CommonName, config.CommonName, from.CommonName, types.StringNull()},
		{&m.Organization, config.Organization, from.Organization, types.StringNull()},
		{&m.Country, config.Country, from.Country, types.StringNull()},
		{&m.KeyType, config.KeyType, from.KeyType, keyType},
	} {
		switch {
		case !a.config.IsNull():
		case chosen:
			*a.planned = a.standard
		default:
			*a.planned = a.otherwise
		}
	}
	if config.PermittedDNSNames.IsNull() {
		switch {
		case method == "generate":
			m.PermittedDNSNames = types.SetNull(types.StringType)
		case completing:
			m.PermittedDNSNames = types.SetUnknown(types.StringType)
		default:
			m.PermittedDNSNames = from.PermittedDNSNames
		}
	}
	if config.ClientOnly.IsNull() {
		switch {
		case method == "generate":
			m.ClientOnly = types.BoolValue(false)
		case completing:
			m.ClientOnly = types.BoolUnknown()
		default:
			m.ClientOnly = from.ClientOnly
		}
	}
}

// onlyForCreation are the arguments that say how to make the CA, and nothing about it later. Removing one, for
// example because the CA in same_root_as is gone, must not replace the CA.
var onlyForCreation = []string{"lifetime_seconds", "root_lifetime_seconds", "same_root_as"}

// replacing returns the attributes whose change needs a new CA. After an import, the state lacks the settings
// that the server does not know, and takes them from the configuration.
func (m *authorityModel) replacing(state *authorityModel, imported bool) []string {
	var out []string
	for _, a := range []struct {
		name            string
		planned, before attr.Value
	}{
		{"issuer_id", m.IssuerID, state.IssuerID},
		{"common_name", m.CommonName, state.CommonName},
		{"organization", m.Organization, state.Organization},
		{"country", m.Country, state.Country},
		{"key_type", m.KeyType, state.KeyType},
		{"method", m.Method, state.Method},
		{"lifetime_seconds", m.LifetimeSeconds, state.LifetimeSeconds},
		{"root_lifetime_seconds", m.RootLifetimeSeconds, state.RootLifetimeSeconds},
		{"same_root_as", m.SameRootAs, state.SameRootAs},
		{"private_key_pem_wo_version", m.PrivateKeyPEMWOVersion, state.PrivateKeyPEMWOVersion},
	} {
		switch {
		case a.planned.Equal(a.before), imported && a.before.IsNull():
		case a.planned.IsNull() && slices.Contains(onlyForCreation, a.name): // the CA stays as it was made
		default:
			out = append(out, a.name)
		}
	}
	if m.Method.ValueString() == "generate" {
		if !m.PermittedDNSNames.Equal(state.PermittedDNSNames) {
			out = append(out, "permitted_dns_names")
		}
		if !m.ClientOnly.Equal(state.ClientOnly) {
			out = append(out, "client_only")
		}
	}
	signed, before := m.SignedCertificatePEM, state.SignedCertificatePEM
	if !signed.IsNull() && !before.IsNull() && (signed.IsUnknown() || !samePEM(signed.ValueString(), before.ValueString())) {
		out = append(out, "signed_certificate_pem")
	}
	return out
}

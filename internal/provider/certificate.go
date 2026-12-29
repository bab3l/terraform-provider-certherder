package provider

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	certherder "github.com/bab3l/go-cert-herder"
)

const (
	orderTimeout  = 10 * time.Minute
	deleteTimeout = 5 * time.Minute
	firstPoll     = 500 * time.Millisecond
	maxPoll       = 5 * time.Second
)

type certificateModel struct {
	ID                 types.String   `tfsdk:"id"`
	Name               types.String   `tfsdk:"name"`
	Domains            types.List     `tfsdk:"domains"`
	ProviderKind       types.String   `tfsdk:"provider_kind"`
	IssuerID           types.String   `tfsdk:"issuer_id"`
	ACMEProvider       types.String   `tfsdk:"acme_provider"`
	CustomACMEURL      types.String   `tfsdk:"custom_acme_url"`
	ChallengeType      types.String   `tfsdk:"challenge_type"`
	ConsumerID         types.String   `tfsdk:"consumer_id"`
	ProfileID          types.String   `tfsdk:"profile_id"`
	DestinationIDs     types.Set      `tfsdk:"destination_ids"`
	Metadata           types.Map      `tfsdk:"metadata"`
	RenewalEnabled     types.Bool     `tfsdk:"renewal_enabled"`
	RenewalLeadSeconds types.Int64    `tfsdk:"renewal_lead_seconds"`
	SunsetAt           types.String   `tfsdk:"sunset_at"`
	WaitForIssue       types.Bool     `tfsdk:"wait_for_issue"`
	Timeouts           timeouts.Value `tfsdk:"timeouts"`

	currentVersion
}

// currentVersion is what changes when the server renews the certificate.
type currentVersion struct {
	Status         types.String `tfsdk:"status"`
	KeyExposed     types.Bool   `tfsdk:"key_exposed"`
	VersionID      types.String `tfsdk:"version_id"`
	Sequence       types.Int64  `tfsdk:"sequence"`
	NotBefore      types.String `tfsdk:"not_before"`
	NotAfter       types.String `tfsdk:"not_after"`
	Fingerprint    types.String `tfsdk:"fingerprint"`
	Serial         types.String `tfsdk:"serial"`
	CertificatePEM types.String `tfsdk:"certificate_pem"`
	ChainPEM       types.String `tfsdk:"chain_pem"`
}

var unknownVersion = currentVersion{
	Status: types.StringUnknown(), KeyExposed: types.BoolUnknown(), VersionID: types.StringUnknown(), Sequence: types.Int64Unknown(),
	NotBefore: types.StringUnknown(), NotAfter: types.StringUnknown(), Fingerprint: types.StringUnknown(), Serial: types.StringUnknown(),
	CertificatePEM: types.StringUnknown(), ChainPEM: types.StringUnknown(),
}

// certificateObject is a certificate, whose latest version here has the PEM texts too.
type certificateObject struct{ *certherder.CertificateDetail }

// certificates is the object for reading. Changes are in [certificateResource].
var certificates = &object[certificateModel, certificateObject]{
	name: "certificate", title: "certificate",
	schema: certificateSchema,
	read: func(ctx context.Context, c *certherder.Client, m *certificateModel) (*certificateObject, error) {
		return getCertificate(ctx, c, m.ID.ValueString())
	},
	set:      (*certificateModel).set,
	revision: func(o *certificateObject) int64 { return o.Revision },
	lookup: lookup[certificateObject]{
		name: "name", optional: []string{"consumer_id"}, hidden: []string{"wait_for_issue", "timeouts"},
		how: "with the given `id` or `name`. Names are unique only for each consumer, so add `consumer_id` if several have the same",
		id:  func(o *certificateObject) string { return o.Id },
		find: byID(getCertificate, func(ctx context.Context, c *certherder.Client, q map[string]string) ([]certificateObject, error) {
			req := c.CertificatesAPI.ListCertificates(ctx).Name(q["name"])
			if id, ok := q["consumer_id"]; ok {
				req = req.ConsumerId(id)
			}
			found, err := certherder.ListAll(req)
			if err != nil || len(found) != 1 {
				return make([]certificateObject, len(found)), err
			}
			o, err := getCertificate(ctx, c, found[0].Id)
			if err != nil {
				return nil, err
			}
			return []certificateObject{*o}, nil
		}),
	},
}

func certificateSchema(ctx context.Context) schema.Schema {
	computed := func(text string) schema.StringAttribute {
		return schema.StringAttribute{Computed: true, MarkdownDescription: text}
	}
	reference := func(text string) schema.StringAttribute {
		return schema.StringAttribute{Optional: true, Validators: []validator.String{uuidText}, MarkdownDescription: text}
	}
	return schema.Schema{
		MarkdownDescription: "A certificate that cert-herder orders, renews and delivers.\n\n" +
			"Creating it orders the certificate and waits until it is there. So does a change of `domains` (other names, not another order), `issuer_id`, `provider_kind`, " +
			"`acme_provider` or `custom_acme_url`. Other changes, such as another profile, apply from the next renewal. " +
			"cert-herder renews by itself. Terraform then only shows the new values of the computed attributes, and plans nothing.\n\n" +
			"With `provider_kind = \"manual\"` nothing is ordered: upload the certificate in cert-herder.\n\n" +
			"The private key is never in the state. Read it with the ephemeral resource `certherder_certificate_private_key`, or have it delivered to a destination.\n\n" +
			"**A failed first order is only a warning:** if it fails, or takes longer than `timeouts` say, the apply succeeds, and `version_id` and the attributes after it are null. " +
			"An error would make Terraform replace the certificate. So it stays, and the next apply orders again, or waits again. " +
			"**If anything depends on the certificate, add the `postcondition` from the example:** it fails the apply, and the certificate still stays. " +
			"If an order after a change fails, that is an error.\n\n" +
			"**Destroying** deletes the certificate with all versions and private keys. It does not revoke it, and copies that were delivered stay where they are.",
		Attributes: map[string]schema.Attribute{
			"id":   idAttribute(),
			"name": nameAttribute("Name, unique for each consumer. It can be part of delivery paths."),
			"domains": schema.ListAttribute{
				Required: true, ElementType: types.StringType, MarkdownDescription: "Host names and IP addresses in the certificate. The first is its common name.",
				Validators: []validator.List{listvalidator.SizeAtLeast(1), listvalidator.ValueStringsAre(lowerCase)},
			},
			"provider_kind": schema.StringAttribute{
				Optional: true, Computed: true,
				Validators: []validator.String{stringvalidator.OneOf("acme", "internal", "manual"), stringvalidator.AtLeastOneOf(path.MatchRoot("issuer_id"))},
				MarkdownDescription: "`acme`, `internal` (issuers of the types `builtin` and `vault_pki`) or `manual`. Required without `issuer_id`; " +
					"otherwise the issuer decides.",
			},
			"issuer_id": reference("ID of the issuer to order from."),
			"acme_provider": schema.StringAttribute{
				Optional: true, Validators: []validator.String{notEmpty},
				MarkdownDescription: "Public CA for `acme` without an `issuer_id`, such as `letsencrypt` or `letsencrypt_staging`, or `custom`.",
			},
			"custom_acme_url": schema.StringAttribute{
				Optional: true, Validators: []validator.String{notEmpty}, MarkdownDescription: "Directory URL, if `acme_provider` is `custom`.",
			},
			"challenge_type": schema.StringAttribute{
				Optional: true, Validators: []validator.String{stringvalidator.OneOf("dns-01", "http-01")},
				MarkdownDescription: "How to prove ownership to an ACME CA: `dns-01` or `http-01`.",
			},
			"consumer_id":     reference("ID of the consumer that owns the certificate, and can read its private keys. Its rules limit the names, profile and issuer."),
			"profile_id":      reference("ID of the profile with the rules for issuing."),
			"destination_ids": idsAttribute("IDs of the destinations to deliver to. Terraform does not wait for deliveries."),
			"metadata": schema.MapAttribute{
				Optional: true, ElementType: types.StringType, MarkdownDescription: "Notes of your own, as text by name.",
			},
			"renewal_enabled": schema.BoolAttribute{
				Optional: true, Computed: true, Default: booldefault.StaticBool(true), MarkdownDescription: "Renew automatically. Default: `true`.",
			},
			"renewal_lead_seconds": secondsAttribute("How long before expiry to renew at the latest. Without it the profile decides, or else the server."),
			"sunset_at": schema.StringAttribute{
				Optional: true, Validators: []validator.String{timeText{}}, MarkdownDescription: "Stop automatic renewal from this time, such as `2027-12-31T00:00:00Z`.",
			},
			"wait_for_issue": schema.BoolAttribute{
				Optional: true, Computed: true, Default: booldefault.StaticBool(true),
				MarkdownDescription: "Wait until an ordered certificate is there. Otherwise the attributes of the version are null, " +
					"or those of the old version, until the next refresh. If the order fails, a later plan orders again. Default: `true`.",
			},
			"timeouts": timeouts.Attributes(ctx, timeouts.Opts{
				Create: true, Update: true, Delete: true,
				CreateDescription: "How long to wait for a new certificate, such as `30m`. Default: `10m`.",
				UpdateDescription: "How long to wait for a certificate that a change orders. Default: `10m`.",
				DeleteDescription: "How long to wait for a running renewal before deleting. Default: `5m`.",
			}),

			"status":          computed("`draft`, `pending_validation`, `issued`, `failed`, `renewing` or `revoked`."),
			"key_exposed":     schema.BoolAttribute{Computed: true, MarkdownDescription: "Others may have the private key, for example because it was kept in Git."},
			"version_id":      computed("ID of the current version. This and the following attributes are null while there is none."),
			"sequence":        schema.Int64Attribute{Computed: true, MarkdownDescription: "Number of the current version, from 1."},
			"not_before":      computed("Start of the current version's validity."),
			"not_after":       computed("When the current version expires."),
			"fingerprint":     computed("SHA-256 of the current version, as lower-case hexadecimal."),
			"serial":          computed("Serial number of the current version, as lower-case hexadecimal."),
			"certificate_pem": computed("The current version, in PEM."),
			"chain_pem":       computed("Intermediate certificates of the current version, in PEM."),
		},
	}
}

func getCertificate(ctx context.Context, c *certherder.Client, id string) (*certificateObject, error) {
	o, _, err := c.CertificatesAPI.GetCertificate(ctx, id).Execute()
	if err != nil {
		return nil, err
	}
	if o.LatestVersion != nil {
		v, _, err := c.CertificatesAPI.GetCertificateVersion(ctx, id, o.LatestVersion.Id).Execute()
		if err != nil {
			return nil, err
		}
		o.LatestVersion = v
	}
	return &certificateObject{o}, nil
}

func (m *certificateModel) set(o *certificateObject) {
	m.ID, m.Name, m.Domains = types.StringValue(o.Id), types.StringValue(o.Name), types.ListValueMust(types.StringType, values(o.Domains))
	m.ProviderKind, m.IssuerID, m.ACMEProvider = text(&o.ProviderKind), text(o.IssuerId), text(o.AcmeProvider)
	m.CustomACMEURL, m.ChallengeType = text(o.CustomAcmeUrl), text(o.ChallengeType)
	m.ConsumerID, m.ProfileID, m.DestinationIDs = text(o.ConsumerId), text(o.ProfileId), setOf(m.DestinationIDs, o.DestinationIds)
	if metadata := o.GetMetadata(); len(metadata) > 0 || !m.Metadata.IsNull() {
		m.Metadata = mapOf(metadata)
	}
	m.RenewalEnabled, m.RenewalLeadSeconds = types.BoolValue(o.RenewalEnabled), types.Int64PointerValue(o.RenewalLeadSeconds)
	m.SunsetAt = sameTime(m.SunsetAt, o.SunsetAt)
	if m.WaitForIssue.IsNull() { // after an import
		m.WaitForIssue = types.BoolValue(true)
	}
	m.currentVersion = currentVersion{Status: text(&o.Status), KeyExposed: types.BoolValue(o.KeyExposed)}
	if v := o.LatestVersion; v != nil {
		m.VersionID, m.Sequence = types.StringValue(v.Id), types.Int64Value(v.Sequence)
		m.NotBefore, m.NotAfter = sameTime(types.StringNull(), &v.NotBefore), sameTime(types.StringNull(), &v.NotAfter)
		m.Fingerprint, m.Serial, m.CertificatePEM, m.ChainPEM = text(v.Fingerprint), text(v.Serial), text(v.CertificatePem), text(v.ChainPem)
	}
}

func newCertificateResource() resource.Resource {
	return &certificateResource{objectResource[certificateModel, certificateObject]{object: certificates}}
}

// certificateResource orders the certificate too.
type certificateResource struct {
	objectResource[certificateModel, certificateObject]
}

var (
	_ resource.ResourceWithModifyPlan     = (*certificateResource)(nil)
	_ resource.ResourceWithValidateConfig = (*certificateResource)(nil)
)

func (r *certificateResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var m certificateModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() || !m.IssuerID.IsNull() {
		return
	}
	switch kind := m.ProviderKind.ValueString(); {
	case kind == string(certherder.PROVIDERKIND_ACME) && m.ACMEProvider.IsNull():
		resp.Diagnostics.AddAttributeError(path.Root("provider_kind"), "Missing CA", "The provider_kind acme needs issuer_id or acme_provider.")
	case kind == string(certherder.PROVIDERKIND_INTERNAL):
		resp.Diagnostics.AddAttributeError(path.Root("provider_kind"), "Missing CA", "The provider_kind internal needs issuer_id.")
	}
}

// orderKey is set while an order that Terraform has to make has not succeeded.
const orderKey = "order"

type pendingOrder struct {
	Replaces string `json:"replaces"`         // the version before, or ""
	Job      string `json:"job,omitempty"`    // the server's job, or "" if there is none that could be waited for
	Failed   bool   `json:"failed,omitempty"` // it has to be ordered again
}

// owed reports whether the next apply has to order, or to wait for the job.
func (p *pendingOrder) owed(wait bool) bool { return p != nil && (wait || p.Failed || p.Job == "") }

func (r *certificateResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || req.State.Raw.IsNull() {
		return
	}
	var plan, config, state certificateModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	pending := getPrivate[pendingOrder](ctx, req.Private, orderKey, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	if config.ProviderKind.IsNull() {
		plan.ProviderKind = state.ProviderKind
		if !plan.IssuerID.Equal(state.IssuerID) {
			plan.ProviderKind = types.StringUnknown() // the new issuer decides
		}
	}
	plan.currentVersion = state.currentVersion
	if pending.owed(plan.WaitForIssue.ValueBool()) || plan.ordersAgain(&state) {
		if plan.ProviderKind.ValueString() != string(certherder.PROVIDERKIND_MANUAL) {
			plan.currentVersion = unknownVersion
		}
	}
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

// ordersAgain reports whether the current version does not fit the plan.
func (m *certificateModel) ordersAgain(state *certificateModel) bool {
	if m.Domains.IsUnknown() || slices.ContainsFunc(m.Domains.Elements(), attr.Value.IsUnknown) {
		return true
	}
	return !slices.Equal(sorted(list(m.Domains)), sorted(list(state.Domains))) ||
		!m.IssuerID.Equal(state.IssuerID) || !m.ProviderKind.Equal(state.ProviderKind) ||
		!m.ACMEProvider.Equal(state.ACMEProvider) || !m.CustomACMEURL.Equal(state.CustomACMEURL)
}

func sorted(s []string) []string {
	slices.Sort(s)
	return slices.Compact(s)
}

func (r *certificateResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan certificateModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	timeout, diags := plan.Timeouts.Create(ctx, orderTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() || !configured(r.client, &resp.Diagnostics) {
		return
	}
	created, err := creating(ctx, func(ctx context.Context, key string) (*certherder.Certificate, error) {
		o, _, err := r.client.CertificatesAPI.CreateCertificate(ctx).CertificateCreate(plan.create()).IdempotencyKey(key).Execute()
		return o, err
	})
	if err != nil {
		resp.Diagnostics.Append(r.notCreated(ctx, req, err))
		return
	}
	r.finish(ctx, created, &plan, nil, nil, timeout, result{&resp.State, resp.Private, &resp.Diagnostics})
}

func (r *certificateResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.objectResource.Read(ctx, req, resp)
	pending := getPrivate[pendingOrder](ctx, req.Private, orderKey, &resp.Diagnostics)
	if pending == nil || resp.Diagnostics.HasError() || resp.State.Raw.IsNull() {
		return
	}
	if pending.Job == "" {
		return
	}
	job, _, err := r.client.JobsAPI.GetJob(ctx, pending.Job).Execute()
	if err != nil && !isGone(err) {
		return // the next refresh can tell
	}
	unfinished := err == nil && (job.State == certherder.JOBSTATE_QUEUED || job.State == certherder.JOBSTATE_RUNNING)
	if !unfinished {
		// A version that is there although the job failed was ordered by someone else since then.
		var version types.String
		resp.Diagnostics.Append(resp.State.GetAttribute(ctx, path.Root("version_id"), &version)...)
		if !version.IsNull() && version.ValueString() != pending.Replaces {
			resp.Diagnostics.Append(resp.Private.SetKey(ctx, orderKey, nil)...)
			return
		}
	}
	pending.Failed = !unfinished || job.State == certherder.JOBSTATE_QUEUED && job.Attempts > 0 && job.GetLastError() != ""
	resp.Diagnostics.Append(setPrivate(ctx, resp.Private, orderKey, pending)...)
}

func (r *certificateResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state certificateModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	timeout, diags := plan.Timeouts.Update(ctx, orderTimeout)
	resp.Diagnostics.Append(diags...)
	revision := storedRevision(ctx, req.Private, &resp.Diagnostics)
	pending := getPrivate[pendingOrder](ctx, req.Private, orderKey, &resp.Diagnostics)
	if resp.Diagnostics.HasError() || !configured(r.client, &resp.Diagnostics) {
		return
	}
	patch := plan.patch()
	patch.Revision = revision
	if plan.ordersAgain(&state) {
		pending = nil // its job does not fit any more
	}
	changed, _, err := r.client.CertificatesAPI.PatchCertificate(ctx, plan.ID.ValueString()).CertificatePatch(patch).Execute()
	if err != nil {
		resp.Diagnostics.Append(failure("update the certificate", err))
		return
	}
	r.finish(ctx, changed, &plan, &state.currentVersion, pending, timeout, result{&resp.State, resp.Private, &resp.Diagnostics})
}

// Delete waits for a running renewal, during which the server refuses.
func (r *certificateResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state certificateModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	timeout, diags := state.Timeouts.Delete(ctx, deleteTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() || !configured(r.client, &resp.Diagnostics) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	err := whileInProgress(ctx, func() error {
		_, err := r.client.CertificatesAPI.DeleteCertificate(ctx, state.ID.ValueString()).Execute()
		return err
	})
	if err != nil && !isGone(err) {
		resp.Diagnostics.Append(failure("delete the certificate", err))
	}
}

// result is where Create and Update leave theirs.
type result struct {
	state   *tfsdk.State
	private privateState
	diags   *diag.Diagnostics
}

const postconditionHint = "To fail the apply in this case, add a postcondition with the condition self.version_id != null to the lifecycle of the resource."

// finish stores a certificate that was created or changed, and then orders it if the plan says so. before is
// the version from the state, or nil for a new certificate. pending is an earlier order for the same
// certificate, if there is one.
func (r *certificateResource) finish(ctx context.Context, changed *certherder.Certificate, plan *certificateModel, before *currentVersion, pending *pendingOrder,
	timeout time.Duration, to result,
) {
	m, id := *plan, changed.Id
	detail, err := detailOf(changed)
	if err != nil {
		to.diags.AddError("Cannot read the server's answer", err.Error())
		return
	}
	m.set(detail)
	if before != nil {
		m.currentVersion = *before
	}
	to.diags.Append(setPrivate(ctx, to.private, revisionKey, changed.Revision)...)
	to.diags.Append(to.state.Set(ctx, &m)...)
	if !plan.VersionID.IsUnknown() || changed.ProviderKind == certherder.PROVIDERKIND_MANUAL || to.diags.HasError() {
		return
	}

	if pending == nil {
		pending = &pendingOrder{Replaces: m.VersionID.ValueString()}
	}
	wait := m.WaitForIssue.ValueBool()
	err = r.order(ctx, id, pending, wait, timeout)
	switch {
	case errors.Is(err, errNotYet):
		to.diags.AddWarning("The certificate is not there yet", "Terraform stopped waiting for it, because it was interrupted or the time in timeouts was over. "+
			"The server goes on with the order, and the next apply waits for it again. Until then, the attributes of the version are those of the old one, or null. "+postconditionHint)
	case err != nil && before == nil:
		// An error would taint the certificate, and the next apply would replace it.
		to.diags.AddWarning("The certificate was created, but its CA did not issue it", failure("", err).Detail()+
			"\n\nThe next apply orders it again. Until then, the attributes of the version are null. "+postconditionHint)
	case err != nil:
		to.diags.Append(failure("get the certificate from its CA", err))
	case wait:
		pending = nil
	}
	if pending == nil {
		to.diags.Append(to.private.SetKey(ctx, orderKey, nil)...)
	} else {
		to.diags.Append(setPrivate(ctx, to.private, orderKey, pending)...)
	}

	o, err := getCertificate(context.WithoutCancel(ctx), r.client, id)
	if err != nil {
		m.currentVersion = currentVersion{Status: text(&changed.Status), KeyExposed: types.BoolValue(changed.KeyExposed)}
		if before != nil {
			m.currentVersion = *before
		}
		to.diags.AddWarning("Cannot read the certificate after the order", err.Error()+"\n\nThe next refresh reads it.")
	} else {
		now := certificateModel{}
		now.set(o)
		m.currentVersion = now.currentVersion
	}
	to.diags.Append(to.state.Set(ctx, &m)...)
}

// errNotYet says that waiting ended before the job.
var errNotYet = errors.New("the job is not finished")

// order orders the certificate unless pending has a job for it already, and waits for the job if wait is true.
// It notes in pending what happened.
func (r *certificateResource) order(ctx context.Context, id string, pending *pendingOrder, wait bool, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if pending.Job != "" && !pending.Failed && wait {
		if _, err := r.client.WaitForJob(ctx, pending.Job, certherder.StopAtFirstFailure()); err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return errNotYet
		}
	}

	pending.Job, pending.Failed = "", false
	var job *certherder.Job
	err := whileInProgress(ctx, func() error {
		var busy error // with another job, for which creating would wait after an interruption too
		o, err := creating(ctx, func(ctx context.Context, key string) (*certherder.Job, error) {
			o, _, err := r.client.CertificatesAPI.IssueCertificate(ctx, id).IdempotencyKey(key).Execute()
			if certherder.ErrorCode(err) == certherder.APIERRORCODE_IN_PROGRESS {
				busy, err = err, nil
			}
			return o, err
		})
		job = o
		return cmp.Or(err, busy)
	})
	switch {
	case ctx.Err() != nil && certherder.ErrorCode(err) == certherder.APIERRORCODE_IN_PROGRESS:
		return errNotYet // another job runs, and this order was not made
	case err != nil:
		pending.Failed = true
		return err
	}
	pending.Job = job.Id
	if !wait {
		return nil
	}
	_, err = r.client.WaitForJob(ctx, job.Id, certherder.StopAtFirstFailure())
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return errNotYet
	}
	var failed *certherder.JobFailedError
	if errors.As(err, &failed) {
		pending.Failed = true
		if failed.Job.State == certherder.JOBSTATE_QUEUED {
			return fmt.Errorf("the order failed: %s\n\nThe server tries again at %s", failed.Job.GetLastError(), failed.Job.GetNextAttemptAt().Format(time.RFC3339))
		}
		return fmt.Errorf("the order failed: %s", failed.Job.GetLastError())
	}
	return err
}

// whileInProgress repeats a request that the server refuses while a job works on the certificate, until ctx ends.
func whileInProgress(ctx context.Context, do func() error) error {
	for poll := firstPoll; ; poll = min(2*poll, maxPoll) {
		err := do()
		if certherder.ErrorCode(err) != certherder.APIERRORCODE_IN_PROGRESS || !sleep(ctx, poll) {
			return err
		}
	}
}

// detailOf converts the answer to a change, which lacks the version.
func detailOf(c *certherder.Certificate) (*certificateObject, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	out := &certherder.CertificateDetail{}
	return &certificateObject{out}, json.Unmarshal(b, out)
}

func optional[T ~string](v types.String) *T {
	if v.IsNull() {
		return nil
	}
	return enum[T](v)
}

func (m *certificateModel) create() certherder.CertificateCreate {
	in := certherder.CertificateCreate{
		Name: m.Name.ValueString(), Domains: list(m.Domains), DestinationIds: list(m.DestinationIDs),
		AcmeProvider: optional[certherder.ACMEProvider](m.ACMEProvider), CustomAcmeUrl: m.CustomACMEURL.ValueStringPointer(),
		ChallengeType: optional[certherder.ChallengeType](m.ChallengeType),
		ConsumerId:    m.ConsumerID.ValueStringPointer(), ProfileId: m.ProfileID.ValueStringPointer(), IssuerId: m.IssuerID.ValueStringPointer(),
		RenewalEnabled: m.RenewalEnabled.ValueBoolPointer(), RenewalLeadSeconds: m.RenewalLeadSeconds.ValueInt64Pointer(),
		SunsetAt: timeOf(m.SunsetAt),
	}
	if !m.ProviderKind.IsUnknown() {
		in.ProviderKind = optional[certherder.ProviderKind](m.ProviderKind)
	}
	if !m.Metadata.IsNull() {
		in.Metadata = m.metadata()
	}
	return in
}

func (m *certificateModel) patch() certherder.CertificatePatch {
	in := certherder.CertificatePatch{
		Name: sent(m.Name), Domains: list(m.Domains), DestinationIds: list(m.DestinationIDs), Metadata: m.metadata(),
		AcmeProvider: enum[certherder.ACMEProvider](m.ACMEProvider), CustomAcmeUrl: sent(m.CustomACMEURL),
		ChallengeType: enum[certherder.ChallengeType](m.ChallengeType),
		ConsumerId:    *certherder.NewNullableString(m.ConsumerID.ValueStringPointer()),
		ProfileId:     *certherder.NewNullableString(m.ProfileID.ValueStringPointer()),
		IssuerId:      *certherder.NewNullableString(m.IssuerID.ValueStringPointer()),

		RenewalEnabled: m.RenewalEnabled.ValueBoolPointer(), RenewalLeadSeconds: *certherder.NewNullableInt64(m.RenewalLeadSeconds.ValueInt64Pointer()),
		SunsetAt: *certherder.NewNullableTime(timeOf(m.SunsetAt)),
	}
	if !m.ProviderKind.IsUnknown() { // otherwise the new issuer decides
		in.ProviderKind = enum[certherder.ProviderKind](m.ProviderKind)
	}
	return in
}

func (m *certificateModel) metadata() *map[string]string {
	out := map[string]string{}
	for k, v := range m.Metadata.Elements() {
		out[k] = v.(types.String).ValueString()
	}
	return &out
}

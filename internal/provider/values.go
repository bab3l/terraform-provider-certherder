package provider

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	certherder "github.com/bab3l/go-cert-herder"
)

// The server leaves out a field without a value, and so an optional attribute without one is null. The
// validators below refuse what the server would store in another form than it was written, because Terraform
// would take that for a bug of the provider.

// notEmpty is for optional text, where null means none.
var notEmpty = stringvalidator.LengthAtLeast(1)

// noSpaces is for names, from which the server would trim spaces, or refuse them.
var noSpaces = stringvalidator.RegexMatches(regexp.MustCompile(`^\S+$`), "must not be empty or have spaces")

var uuidText = stringvalidator.RegexMatches(regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`), "must be the ID of an object, a UUID in lower case")

var lowerCase = stringvalidator.RegexMatches(regexp.MustCompile(`^[^\sA-Z]+$`), "must be in lower case, without spaces")

// timeText checks an RFC 3339 time.
type timeText struct{}

func (timeText) Description(context.Context) string {
	return "must be a time such as 2027-01-31T00:00:00Z"
}

func (v timeText) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (v timeText) ValidateString(ctx context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if _, err := time.Parse(time.RFC3339, req.ConfigValue.ValueString()); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid time", "This "+v.Description(ctx)+".")
	}
}

// secretText checks a secret without repeating it, as the usual validators do.
type secretText struct {
	pattern *regexp.Regexp
	rule    string
}

var notEmptySecret = secretText{regexp.MustCompile(`(?s).`), "must not be empty"}

func (v secretText) Description(context.Context) string { return v.rule }

func (v secretText) MarkdownDescription(context.Context) string { return v.rule }

func (v secretText) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() || v.pattern.MatchString(req.ConfigValue.ValueString()) {
		return
	}
	resp.Diagnostics.AddAttributeError(req.Path, "Invalid secret", "This "+v.rule+".")
}

// text converts optional text, which can be an enum.
func text[T ~string](v *T) types.String {
	if v == nil || *v == "" {
		return types.StringNull()
	}
	return types.StringValue(string(*v))
}

// sent returns text for an update, in which "" clears a field.
func sent(v types.String) *string {
	s := v.ValueString()
	return &s
}

// list returns the strings in a list or set, and [] rather than nil if there are none, which the client would
// not send.
func list(v interface{ Elements() []attr.Value }) []string {
	out := []string{}
	for _, e := range v.Elements() {
		out = append(out, e.(types.String).ValueString())
	}
	return out
}

func values(list []string) []attr.Value {
	out := make([]attr.Value, len(list))
	for i, s := range list {
		out[i] = types.StringValue(s)
	}
	return out
}

// setOf converts a list from the server. An empty one stays null if it was.
func setOf(before types.Set, list []string) types.Set {
	if len(list) == 0 && before.IsNull() {
		return types.SetNull(types.StringType)
	}
	return types.SetValueMust(types.StringType, values(list))
}

// sameTime converts a time from the server. It stays written as before if it is the same.
func sameTime(before types.String, t *time.Time) types.String {
	if t == nil {
		return types.StringNull()
	}
	if old, err := time.Parse(time.RFC3339, before.ValueString()); err == nil && old.Equal(*t) {
		return before
	}
	return types.StringValue(t.UTC().Format(time.RFC3339Nano))
}

// timeOf reads a time that timeText has checked.
func timeOf(v types.String) *time.Time {
	t, err := time.Parse(time.RFC3339, v.ValueString())
	if err != nil {
		return nil
	}
	return &t
}

// secretUpdate returns what to send for a write-only secret: its value if its version changed or the server
// has dropped the old one, null if it was removed from the configuration, and otherwise nothing.
func secretUpdate(value types.String, version, before types.Int64, dropped bool) (out certherder.NullableString) {
	switch {
	case value.IsNull() && !before.IsNull():
		out.Set(nil)
	case !value.IsNull() && (dropped || !version.Equal(before)):
		out.Set(value.ValueStringPointer())
	}
	return out
}

// errGone is for an object that exists but counts as deleted.
var errGone = errors.New("not found")

// isGone reports that cert-herder itself says that there is no such object. A 404 of something else, such as a
// proxy, must not make Terraform forget objects.
func isGone(err error) bool { return errors.Is(err, errGone) || certherder.IsNotFound(err) }

// failure explains an error from the server. secrets are what it must not show.
func failure(doing string, err error, secrets ...string) diag.Diagnostic {
	hint := ""
	switch certherder.ErrorCode(err) {
	case certherder.APIERRORCODE_CHANGED:
		hint = "Something else changed the object after Terraform read it. Nothing was overwritten. Make a new plan, and check what it would undo."
	case certherder.APIERRORCODE_EXISTS:
		hint = "To manage the object that exists already, import it."
	case certherder.APIERRORCODE_IN_USE:
		hint = "Something else still needs the object. If this apply also removes the reference to it, Terraform deletes first and updates later: " +
			"remove the reference in one apply and the object in the next. Setting create_before_destroy in the lifecycle of the object, before that, also helps."
	case certherder.APIERRORCODE_FORBIDDEN:
		hint = "The role of the provider's API key does not permit this. Most resources need the role admin."
	}
	return diag.NewErrorDiagnostic("Cannot "+doing, masked(strings.TrimSpace(fmt.Sprintf("%s\n\n%s", err, hint)), secrets))
}

// enum converts required text for an update.
func enum[T ~string](v types.String) *T {
	s := T(v.ValueString())
	return &s
}

func mapOf(m map[string]string) types.Map {
	out := map[string]attr.Value{}
	for k, v := range m {
		out[k] = types.StringValue(v)
	}
	return types.MapValueMust(types.StringType, out)
}

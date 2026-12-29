package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	certherder "github.com/bab3l/go-cert-herder"
)

// createTimeout limits a creation. The provider's request timeout only limits each try.
const createTimeout = 2 * time.Minute

// unknownResult is the error if it stays unknown whether the server has created something.
type unknownResult struct{ error }

func (e unknownResult) Unwrap() error { return e.error }

// creating calls create until its result is known. It goes on if Terraform is interrupted: otherwise the
// object could exist without being in the state, such as an API key that works. All tries have the same
// Idempotency-Key, so there is one object at most.
func creating[O any](ctx context.Context, create func(ctx context.Context, key string) (*O, error)) (*O, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), createTimeout)
	defer cancel()
	key := certherder.NewIdempotencyKey()
	for poll := firstPoll; ; poll = min(2*poll, maxPoll) {
		o, err := create(ctx, key)
		if err == nil || !resultUnknown(err) {
			return o, err
		}
		if !sleep(ctx, poll) {
			return o, unknownResult{err}
		}
	}
}

func resultUnknown(err error) bool {
	switch status := certherder.StatusCode(err); status {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default: // no answer, or one that could not be read, or an earlier try is still running
		return status < http.StatusMultipleChoices || certherder.ErrorCode(err) == certherder.APIERRORCODE_IN_PROGRESS
	}
}

// notCreated explains a failed creation.
func (r *objectResource[M, O]) notCreated(ctx context.Context, req resource.CreateRequest, err error) diag.Diagnostic {
	if !errors.As(err, new(unknownResult)) {
		return failure("create the "+r.title, err, secretsIn(req.Config.Raw)...)
	}
	named := ""
	for _, attribute := range []string{"name", "domain", "common_name"} {
		var v types.String
		if _, ok := req.Plan.Schema.GetAttributes()[attribute]; ok && !req.Plan.GetAttribute(ctx, path.Root(attribute), &v).HasError() && v.ValueString() != "" {
			named = fmt.Sprintf(" with the %s %q", attribute, v.ValueString())
			break
		}
	}
	what := "delete it, or import it,"
	if r.name == credentials.name { // its secret may be lost, and nobody would know that the key works
		what = "delete it"
	}
	return failure("tell whether the "+r.title+" was created", fmt.Errorf("%w\n\nThe server may have created it, but Terraform does not know it. "+
		"Look in cert-herder for the %s%s that was created just now. If it is there, %s before you apply again", err, r.title, named, what),
		secretsIn(req.Config.Raw)...)
}

// secretsIn returns the write-only values of a configuration.
func secretsIn(config tftypes.Value) []string {
	var out []string
	_ = tftypes.Walk(config, func(p *tftypes.AttributePath, v tftypes.Value) (bool, error) {
		name, _ := p.LastStep().(tftypes.AttributeName)
		var s string
		if strings.HasSuffix(string(name), "_wo") && v.IsKnown() && !v.IsNull() && v.As(&s) == nil {
			out = append(out, s)
		}
		return true, nil
	})
	return out
}

// masked hides secrets in a message, in case the server repeats what it got. Text of several lines can come
// back in parts.
func masked(message string, secrets []string) string {
	var parts []string
	for _, s := range secrets {
		parts = append(parts, s)
		for line := range strings.Lines(s) {
			if line = strings.TrimSpace(line); !strings.HasPrefix(line, "-----") {
				parts = append(parts, line)
			}
		}
	}
	slices.SortFunc(parts, func(a, b string) int { return len(b) - len(a) })
	for _, s := range parts {
		if s != "" {
			message = strings.ReplaceAll(message, s, "(secret)")
		}
	}
	return message
}

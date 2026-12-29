package provider

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	certherder "github.com/bab3l/go-cert-herder"
)

// script answers one request after another, and repeats the last answer. Without a network, synctest can skip
// the waiting.
type script struct {
	answers  []answer
	requests []*http.Request
}

type answer struct {
	status int // 0 for a broken connection
	body   string
}

func (s *script) RoundTrip(req *http.Request) (*http.Response, error) {
	s.requests = append(s.requests, req)
	a := s.answers[min(len(s.requests), len(s.answers))-1]
	if a.status == 0 {
		return nil, errors.New("connection reset")
	}
	return &http.Response{
		StatusCode: a.status, Status: http.StatusText(a.status), Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(a.body)), Request: req,
	}, nil
}

func (s *script) client(t *testing.T) *certherder.Client {
	t.Helper()
	c, err := certherder.New("http://certs.test", testKey, certherder.WithHTTPClient(&http.Client{Transport: s}))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

const jobID = "00000000-0000-0000-0000-0000000000aa"

func job(state string, attempts string, more string) string {
	return `{"id":"` + jobID + `","kind":"cert.issue","certificate_id":"` + jobID + `","state":"` + state + `","attempts":` + attempts +
		`,"max_attempts":5,"requested_by":"test","created_at":"2027-01-01T00:00:00Z","updated_at":"2027-01-01T00:00:00Z"` + more + `}`
}

func apiError(code string) string { return `{"error":{"code":"` + code + `","message":"no"}}` }

func certificatesOf(t *testing.T, s *script) *certificateResource {
	return &certificateResource{objectResource[certificateModel, certificateObject]{object: certificates, client: s.client(t)}}
}

func TestOrder(t *testing.T) {
	const failed = `,"last_error":"the CA said no","next_attempt_at":"2027-01-01T00:15:00Z"`
	busy := answer{409, apiError("in_progress")}
	for _, test := range []struct {
		name     string
		pending  pendingOrder
		answers  []answer
		noWait   bool
		want     string // part of the error, or "" for none
		requests string // the methods
		after    pendingOrder
		longest  time.Duration
	}{
		{
			name: "succeeds", answers: []answer{{202, job("queued", "0", "")}, {200, job("running", "1", "")}, {200, job("succeeded", "1", "")}},
			requests: "POST GET GET", after: pendingOrder{Job: jobID}, longest: 2 * time.Second,
		},
		{name: "does not wait", answers: []answer{{202, job("queued", "0", "")}}, noWait: true, requests: "POST", after: pendingOrder{Job: jobID}},
		{
			name: "fails", answers: []answer{{202, job("queued", "0", "")}, {200, job("failed", "1", failed)}},
			want: "the order failed: the CA said no", requests: "POST GET", after: pendingOrder{Job: jobID, Failed: true},
		},
		{
			name: "stops at the first failure", answers: []answer{{202, job("queued", "0", "")}, {200, job("queued", "1", failed)}},
			want: "tries again at 2027-01-01T00:15:00Z", requests: "POST GET", after: pendingOrder{Job: jobID, Failed: true},
		},
		{ // the server starts a job that failed before at once, and keeps its error
			name: "job with earlier tries", answers: []answer{{202, job("queued", "0", failed)}, {200, job("queued", "0", failed)}, {200, job("succeeded", "1", "")}},
			requests: "POST GET GET", after: pendingOrder{Job: jobID}, longest: time.Second,
		},
		{
			name: "takes too long", answers: []answer{{202, job("queued", "0", "")}, {200, job("running", "1", "")}},
			want: errNotYet.Error(), after: pendingOrder{Job: jobID}, longest: time.Minute,
		},
		{
			name: "another job runs first", answers: []answer{busy, busy, busy, busy, busy, {202, job("queued", "0", "")}, {200, job("succeeded", "1", "")}},
			requests: "POST POST POST POST POST POST GET", after: pendingOrder{Job: jobID}, longest: 30 * time.Second,
		},
		{name: "another job takes too long", answers: []answer{busy}, want: errNotYet.Error(), longest: time.Minute + time.Second},
		{name: "refused", answers: []answer{{403, apiError("forbidden")}}, want: "forbidden", requests: "POST", after: pendingOrder{Failed: true}},
		{
			name: "waits again without another order", pending: pendingOrder{Job: jobID}, answers: []answer{{200, job("running", "1", "")}, {200, job("succeeded", "1", "")}},
			requests: "GET GET", after: pendingOrder{Job: jobID}, longest: time.Second,
		},
		{
			name: "waits again, and it fails", pending: pendingOrder{Job: jobID},
			answers:  []answer{{200, job("failed", "1", failed)}, {202, job("queued", "0", "")}, {200, job("succeeded", "1", "")}},
			requests: "GET POST GET", after: pendingOrder{Job: jobID}, longest: time.Second,
		},
		{
			name: "orders again after a failure", pending: pendingOrder{Job: "old", Failed: true}, answers: []answer{{202, job("queued", "0", "")}, {200, job("succeeded", "1", "")}},
			requests: "POST GET", after: pendingOrder{Job: jobID},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := &script{answers: test.answers}
				start := time.Now()
				err := certificatesOf(t, s).order(t.Context(), jobID, &test.pending, !test.noWait, time.Minute)
				if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
					t.Errorf("got the error %v, want %q", err, test.want)
				}
				if got := s.methods(); test.requests != "" && got != test.requests {
					t.Errorf("got the requests %s, want %s", got, test.requests)
				}
				if test.pending != test.after {
					t.Errorf("pending is %+v, want %+v", test.pending, test.after)
				}
				if d := time.Since(start); d > test.longest {
					t.Errorf("took %s", d)
				}
			})
		})
	}
}

func (s *script) methods() string {
	var out []string
	for _, r := range s.requests {
		out = append(out, r.Method)
	}
	return strings.Join(out, " ")
}

// An interruption ends the waiting at once, but not the order itself.
func TestInterruptedOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		s, pending := &script{answers: []answer{{0, ""}, {202, job("queued", "0", "")}, {200, job("running", "1", "")}}}, pendingOrder{}
		if err := certificatesOf(t, s).order(ctx, jobID, &pending, true, time.Minute); !errors.Is(err, errNotYet) {
			t.Errorf("got the error %v", err)
		}
		if pending.Job != jobID || pending.Failed {
			t.Errorf("pending is %+v", pending)
		}
	})
}

const consumerJSON = `{"id":"` + jobID + `","name":"a","name_patterns":["a.test"],"profile_ids":[],"issuer_ids":[],"revision":1,` +
	`"created_at":"2027-01-01T00:00:00Z","updated_at":"2027-01-01T00:00:00Z"}`

// Answers get lost, more often than the client itself repeats a request, and Terraform is interrupted. The
// server recognises each request by its key.
func TestCreationGoesOn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		s := &script{answers: []answer{{0, ""}, {0, ""}, {504, "gateway"}, {409, apiError("in_progress")}, {0, ""}, {0, ""}, {201, consumerJSON}}}
		client, m := s.client(t), &consumerModel{}
		o, err := creating(ctx, func(ctx context.Context, key string) (*certherder.Consumer, error) {
			return consumers.create(ctx, client, key, m, m)
		})
		if err != nil || o.Id != jobID {
			t.Fatalf("%v, %v", o, err)
		}
		key := s.requests[0].Header.Get("Idempotency-Key")
		for _, r := range s.requests {
			if got := r.Header.Get("Idempotency-Key"); key == "" || got != key {
				t.Errorf("the keys are %q and %q", key, got)
			}
		}
		if len(s.requests) != 7 {
			t.Errorf("%d requests", len(s.requests))
		}
	})
}

// objectOf builds the plan or state of a resource from its text attributes.
func objectOf(t *testing.T, r resource.Resource, attributes map[string]string) (schema.Schema, tftypes.Value) {
	t.Helper()
	var resp resource.SchemaResponse
	r.Schema(t.Context(), resource.SchemaRequest{}, &resp)
	values := map[string]tftypes.Value{}
	for name, at := range resp.Schema.Type().TerraformType(t.Context()).(tftypes.Object).AttributeTypes {
		values[name] = tftypes.NewValue(at, nil)
		if s, ok := attributes[name]; ok {
			values[name] = tftypes.NewValue(at, s)
		}
	}
	return resp.Schema, tftypes.NewValue(resp.Schema.Type().TerraformType(t.Context()), values)
}

func createCredential(t *testing.T, s *script) string {
	t.Helper()
	r := &objectResource[credentialModel, certherder.Credential]{object: credentials, client: s.client(t)}
	const secret = "the-secret-of-this-key-that-nobody-may-see-000"
	sch, raw := objectOf(t, r, map[string]string{"name": "deploy", "role": "admin", "expires_at": "2028-01-01T00:00:00Z", "secret_wo": secret})
	var resp resource.CreateResponse
	r.Create(t.Context(), resource.CreateRequest{Plan: tfsdk.Plan{Schema: sch, Raw: raw}, Config: tfsdk.Config{Schema: sch, Raw: raw}}, &resp)
	got := messages(resp.Diagnostics)
	if strings.Contains(got, secret) {
		t.Errorf("the message has the secret: %s", got)
	}
	return got
}

func TestUnknownCreationNamesTheObject(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		got := createCredential(t, &script{answers: []answer{{0, ""}}})
		if !strings.Contains(got, `The server may have created it`) || !strings.Contains(got, `API key with the name "deploy"`) {
			t.Errorf("the message does not say what to look for: %s", got)
		}
		if !strings.Contains(got, "delete it before") || strings.Contains(got, "import") {
			t.Errorf("an API key must only be deleted: %s", got)
		}
		if d := time.Since(start); d > createTimeout+time.Second {
			t.Errorf("took %s", d)
		}
	})
}

func TestSecretsAreMasked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		got := createCredential(t, &script{answers: []answer{{400, `{"error":{"code":"invalid","message":"bad value the-secret-of-this-key-that-nobody-may-see-000 in body"}}`}}})
		if !strings.Contains(got, "bad value (secret) in body") {
			t.Errorf("got %s", got)
		}
	})
	if got := masked(`bad key "QUJD\nREVG"`, []string{"-----BEGIN X-----\nQUJD\nREVG\n-----END X-----\n"}); got != `bad key "(secret)\n(secret)"` {
		t.Errorf("got %s", got)
	}
}

// Only cert-herder's own answer says that an object is gone, not the 404 of a proxy.
func TestNotFoundOfSomethingElse(t *testing.T) {
	for _, test := range []struct {
		name string
		answer
		gone bool
	}{{"server", answer{404, apiError("not_found")}, true}, {"proxy", answer{404, "<html>404 page not found</html>"}, false}} {
		t.Run(test.name, func(t *testing.T) {
			for _, r := range []resource.Resource{
				&objectResource[dnsZoneModel, certherder.DNSZone]{object: dnsZones, client: (&script{answers: []answer{test.answer}}).client(t)},
				&objectResource[credentialModel, certherder.Credential]{object: credentials, client: (&script{answers: []answer{test.answer}}).client(t)},
				certificatesOf(t, &script{answers: []answer{test.answer}}),
			} {
				sch, raw := objectOf(t, r, map[string]string{"id": jobID})
				read := resource.ReadResponse{State: tfsdk.State{Schema: sch, Raw: raw}}
				if c, ok := r.(*certificateResource); ok {
					c.objectResource.Read(t.Context(), resource.ReadRequest{State: read.State}, &read) // the rest needs private state
				} else {
					r.Read(t.Context(), resource.ReadRequest{State: read.State}, &read)
				}
				if read.State.Raw.IsNull() != test.gone || read.Diagnostics.HasError() == test.gone {
					t.Errorf("%T: read: gone %v, %s", r, read.State.Raw.IsNull(), messages(read.Diagnostics))
				}
				var deleted resource.DeleteResponse
				r.Delete(t.Context(), resource.DeleteRequest{State: tfsdk.State{Schema: sch, Raw: raw}}, &deleted)
				if deleted.Diagnostics.HasError() == test.gone {
					t.Errorf("%T: delete: %s", r, messages(deleted.Diagnostics))
				}
			}
		})
	}
}

func TestFailureHints(t *testing.T) {
	for code, want := range map[string]string{
		"changed": "Nothing was overwritten", "exists": "import it", "in_use": "create_before_destroy", "forbidden": "role admin", "invalid": "",
	} {
		synctest.Test(t, func(t *testing.T) {
			s := &script{answers: []answer{{409, apiError(code)}}}
			_, err := getConsumer(t.Context(), s.client(t), jobID)
			if got := failure("test", err).Detail(); !strings.Contains(got, want) {
				t.Errorf("%s: %q lacks %q", code, got, want)
			}
		})
	}
}

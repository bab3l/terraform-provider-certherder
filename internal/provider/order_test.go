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

func TestOrder(t *testing.T) {
	const failed = `,"last_error":"the CA said no","next_attempt_at":"2027-01-01T00:15:00Z"`
	for _, test := range []struct {
		name     string
		answers  []answer
		noWait   bool
		want     string // part of the error, or "" for none
		requests int
		longest  time.Duration
	}{
		{
			"succeeds", []answer{{202, job("queued", "0", "")}, {200, job("running", "1", "")}, {200, job("succeeded", "1", "")}}, false, "", 3, 2 * time.Second,
		},
		{"does not wait", []answer{{202, job("queued", "0", "")}}, true, "", 1, 0},
		{"fails", []answer{{202, job("queued", "0", "")}, {200, job("failed", "1", failed)}}, false, "the order failed: the CA said no", 2, time.Second},
		{
			"waits for the server's next try", []answer{{202, job("queued", "0", "")}, {200, job("queued", "1", failed)}}, false, "tries again at 2027-01-01T00:15:00Z", 2, time.Second,
		},
		{ // a job that failed before and is started at once by the order
			"job with earlier tries", []answer{{202, job("queued", "2", failed)}, {200, job("succeeded", "3", "")}}, false, "", 2, time.Second,
		},
		{"takes too long", []answer{{202, job("queued", "0", "")}, {200, job("running", "1", "")}}, false, "not there in time", 0, time.Minute},
		{
			"another job runs first", []answer{
				{409, apiError("in_progress")}, {409, apiError("in_progress")}, {409, apiError("in_progress")}, {409, apiError("in_progress")}, {409, apiError("in_progress")},
				{202, job("queued", "0", "")}, {200, job("succeeded", "1", "")},
			}, false, "", 7, 30 * time.Second,
		},
		{"refused", []answer{{403, apiError("forbidden")}}, false, "forbidden", 1, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := &script{answers: test.answers}
				r := &certificateResource{objectResource[certificateModel, certificateObject]{object: certificates, client: s.client(t)}}
				start := time.Now()
				err := r.order(t.Context(), jobID, !test.noWait, time.Minute)
				if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
					t.Errorf("got the error %v, want %q", err, test.want)
				}
				if test.requests != 0 && len(s.requests) != test.requests {
					t.Errorf("%d requests, want %d", len(s.requests), test.requests)
				}
				if d := time.Since(start); d > test.longest {
					t.Errorf("took %s", d)
				}
			})
		})
	}
}

// The answer to a creation got lost: the server recognises the second request by its key.
func TestCreationIsRepeatedWithTheSameKey(t *testing.T) {
	const consumer = `{"id":"` + jobID + `","name":"a","name_patterns":["a.test"],"profile_ids":[],"issuer_ids":[],"revision":1,` +
		`"created_at":"2027-01-01T00:00:00Z","updated_at":"2027-01-01T00:00:00Z"}`
	synctest.Test(t, func(t *testing.T) {
		s := &script{answers: []answer{{0, ""}, {201, consumer}}}
		m := &consumerModel{}
		if _, err := consumers.create(context.Background(), s.client(t), m, m); err != nil {
			t.Fatal(err)
		}
		first, second := s.requests[0].Header.Get("Idempotency-Key"), s.requests[1].Header.Get("Idempotency-Key")
		if len(s.requests) != 2 || first == "" || first != second {
			t.Errorf("%d requests with the keys %q and %q", len(s.requests), first, second)
		}
	})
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

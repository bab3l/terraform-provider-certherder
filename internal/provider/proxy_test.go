package provider

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"sync"
	"testing"
)

// proxy is between Terraform and the server, and can disturb the connection.
type proxy struct {
	*httptest.Server
	mu       sync.Mutex
	disturb  func(w http.ResponseWriter, r *http.Request, forward http.Handler) bool // true if it has answered
	requests map[string]int
}

func newProxy(t *testing.T) *proxy {
	t.Helper()
	target, err := url.Parse(os.Getenv("CERT_HERDER_URL"))
	if err != nil {
		t.Fatal(err)
	}
	p := &proxy{requests: map[string]int{}}
	forward := httputil.NewSingleHostReverseProxy(target)
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		disturb := p.disturb
		p.requests[r.Method+" "+r.URL.Path]++
		p.mu.Unlock()
		if disturb == nil || !disturb(w, r, forward) {
			forward.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(p.Close)
	return p
}

func (p *proxy) set(disturb func(w http.ResponseWriter, r *http.Request, forward http.Handler) bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.disturb = disturb
}

func (p *proxy) count(request string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.requests[request]
}

// notHere is the answer of a proxy that does not know the server.
func notHere(w http.ResponseWriter, _ *http.Request, _ http.Handler) bool {
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, "<html>404 page not found</html>")
	return true
}

// answerAs forwards the request, and lets change edit the JSON of the answer.
func answerAs(w http.ResponseWriter, r *http.Request, forward http.Handler, change func(map[string]any)) {
	rec := httptest.NewRecorder()
	r.Header.Del("Accept-Encoding")
	forward.ServeHTTP(rec, r)
	body := rec.Body.Bytes()
	var v map[string]any
	if rec.Code < 300 && json.Unmarshal(body, &v) == nil {
		change(v)
		body, _ = json.Marshal(v)
	}
	w.Header().Set("Content-Type", rec.Header().Get("Content-Type"))
	w.WriteHeader(rec.Code)
	_, _ = w.Write(body)
}

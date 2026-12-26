package webhook

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fakeProvider struct {
	changes *Changes
	ctxErr  error
	fail    bool
}

func (f *fakeProvider) DomainFilter() DomainFilter {
	return DomainFilter{Include: []string{"example.de"}}
}

func (f *fakeProvider) Records(context.Context) ([]*Endpoint, error) {
	if f.fail {
		return nil, errors.New("boom")
	}
	return []*Endpoint{{DNSName: "a.example.de", RecordType: "A", Targets: []string{"192.0.2.1"}, RecordTTL: 300}}, nil
}

func (f *fakeProvider) ApplyChanges(ctx context.Context, ch *Changes) error {
	f.changes, f.ctxErr = ch, ctx.Err()
	if f.fail {
		return errors.New("boom")
	}
	return nil
}

func (f *fakeProvider) AdjustEndpoints(eps []*Endpoint) ([]*Endpoint, error) {
	for _, ep := range eps {
		ep.RecordTTL = 42
	}
	return eps, nil
}

func serve(t *testing.T, p Provider, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Accept", MediaType)
	rec := httptest.NewRecorder()
	Handler(p, slog.New(slog.NewTextHandler(io.Discard, nil))).ServeHTTP(rec, req)
	return rec
}

func TestNegotiate(t *testing.T) {
	rec := serve(t, &fakeProvider{}, http.MethodGet, "/", "")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != MediaType {
		t.Fatalf("%d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if strings.TrimSpace(rec.Body.String()) != `{"include":["example.de"]}` {
		t.Fatalf("body %s", rec.Body)
	}
	if serve(t, &fakeProvider{}, http.MethodGet, "/unknown", "").Code != http.StatusNotFound {
		t.Fatal("unknown paths are 404")
	}
}

func TestRecords(t *testing.T) {
	rec := serve(t, &fakeProvider{}, http.MethodGet, "/records", "")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != MediaType {
		t.Fatalf("%d", rec.Code)
	}
	want := `[{"dnsName":"a.example.de","targets":["192.0.2.1"],"recordType":"A","recordTTL":300}]`
	if strings.TrimSpace(rec.Body.String()) != want {
		t.Fatalf("body %s", rec.Body)
	}
	if serve(t, &fakeProvider{fail: true}, http.MethodGet, "/records", "").Code != http.StatusInternalServerError {
		t.Fatal("provider errors are 500 (external-dns retries them)")
	}
}

func TestApplyChanges(t *testing.T) {
	p := &fakeProvider{}
	body := `{"create":[{"dnsName":"b.example.de","targets":["192.0.2.2"],"recordType":"A"}],"updateOld":[],"updateNew":[],"delete":[{"dnsName":"c.example.de","targets":["x"],"recordType":"TXT"}]}`
	rec := serve(t, p, http.MethodPost, "/records", body)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if len(p.changes.Create) != 1 || p.changes.Create[0].DNSName != "b.example.de" || len(p.changes.Delete) != 1 {
		t.Fatalf("%+v", p.changes)
	}
	if serve(t, p, http.MethodPost, "/records", "{").Code != http.StatusBadRequest {
		t.Fatal("bad json is 400")
	}
	if serve(t, &fakeProvider{fail: true}, http.MethodPost, "/records", "{}").Code != http.StatusInternalServerError {
		t.Fatal("apply errors are 500")
	}
}

func TestApplyChangesOutlivesTheRequest(t *testing.T) {
	p := &fakeProvider{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodPost, "/records", strings.NewReader("{}")).WithContext(ctx)
	Handler(p, slog.New(slog.NewTextHandler(io.Discard, nil))).ServeHTTP(httptest.NewRecorder(), req)
	if p.ctxErr != nil {
		t.Fatal("ApplyChanges must not be cancelled with the request")
	}
}

func TestAdjustEndpoints(t *testing.T) {
	rec := serve(t, &fakeProvider{}, http.MethodPost, "/adjustendpoints", `[{"dnsName":"a.example.de","recordType":"A","targets":["192.0.2.1"]}]`)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != MediaType {
		t.Fatalf("%d", rec.Code)
	}
	var out []Endpoint
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out) != 1 || out[0].RecordTTL != 42 {
		t.Fatalf("%v %s", err, rec.Body)
	}
}

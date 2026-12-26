package compat

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"sigs.k8s.io/external-dns/controller"
	"sigs.k8s.io/external-dns/endpoint"
	"sigs.k8s.io/external-dns/pkg/apis/externaldns"
	"sigs.k8s.io/external-dns/plan"
	webhookclient "sigs.k8s.io/external-dns/provider/webhook"
	"sigs.k8s.io/external-dns/registry/txt"

	"github.com/domaincru-sh/external-dns-webhook/internal/domaincrush"
	"github.com/domaincru-sh/external-dns-webhook/internal/provider"
	"github.com/domaincru-sh/external-dns-webhook/internal/webhook"
)

// fakeDomaincrush serves the parts of the domaincrush API the webhook uses,
// with the same JSON as the real API.
type fakeDomaincrush struct {
	mu      sync.Mutex
	domains []domaincrush.Domain
	records map[string][]map[string]any
	nextID  int
	writes  int
}

func (f *fakeDomaincrush) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer dcr_compat" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1"), "/"), "/")
	switch {
	case len(parts) == 1 && parts[0] == "domains" && r.Method == http.MethodGet:
		if r.URL.Query().Get("page") != "1" {
			_ = json.NewEncoder(w).Encode(map[string]any{"domains": []any{}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"domains": f.domains})
	case len(parts) == 3 && parts[2] == "dns" && r.Method == http.MethodGet:
		recs := f.records[parts[1]]
		if recs == nil {
			recs = []map[string]any{}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"records": recs})
	case len(parts) == 3 && parts[2] == "dns" && r.Method == http.MethodPost:
		rec := map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&rec)
		f.nextID++
		rec["id"] = fmt.Sprintf("r%d", f.nextID)
		f.records[parts[1]] = append(f.records[parts[1]], rec)
		f.writes++
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(rec)
	case len(parts) == 4 && (r.Method == http.MethodPut || r.Method == http.MethodDelete):
		recs := f.records[parts[1]]
		for i, rec := range recs {
			if rec["id"] != parts[3] {
				continue
			}
			f.writes++
			if r.Method == http.MethodDelete {
				f.records[parts[1]] = append(recs[:i], recs[i+1:]...)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			upd := map[string]any{}
			_ = json.NewDecoder(r.Body).Decode(&upd)
			upd["id"] = parts[3]
			recs[i] = upd
			_ = json.NewEncoder(w).Encode(upd)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not_found","message":"DNS record not found"}`))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeDomaincrush) state(domainID string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.records[domainID] {
		s := fmt.Sprintf("%v %v %v", r["name"], r["type"], r["value"])
		if p, ok := r["priority"]; ok {
			s += fmt.Sprintf(" prio=%v", p)
		}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func (f *fakeDomaincrush) writeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.writes
}

type staticSource struct {
	mu  sync.Mutex
	eps []*endpoint.Endpoint
}

func (s *staticSource) Endpoints(context.Context) ([]*endpoint.Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*endpoint.Endpoint, 0, len(s.eps))
	for _, ep := range s.eps {
		out = append(out, ep.DeepCopy())
	}
	return out, nil
}

func (s *staticSource) AddEventHandler(context.Context, func()) {}

func (s *staticSource) set(eps ...*endpoint.Endpoint) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.eps = eps
}

// syncBuffer is a goroutine-safe log sink.
type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type harness struct {
	logs *syncBuffer
	api  *fakeDomaincrush
	src  *staticSource
	ctrl *controller.Controller
}

// Record types external-dns manages by default.
var defaultTypes = []string{endpoint.RecordTypeA, endpoint.RecordTypeAAAA, endpoint.RecordTypeCNAME}

func newHarness(t *testing.T, txtPrefix string, managed []string, seed ...map[string]any) *harness {
	t.Helper()
	api := &fakeDomaincrush{
		domains: []domaincrush.Domain{{ID: "d1", Name: "example.de", Active: true}},
		records: map[string][]map[string]any{"d1": seed},
	}
	apiSrv := httptest.NewServer(api)
	t.Cleanup(apiSrv.Close)

	logs := &syncBuffer{}
	log := slog.New(slog.NewTextHandler(logs, nil))
	p := provider.New(domaincrush.NewClient(apiSrv.URL+"/v1", "dcr_compat", "compat"), provider.Config{DefaultTTL: 300}, log)
	hookSrv := httptest.NewServer(webhook.Handler(p, log))
	t.Cleanup(hookSrv.Close)

	cfg := externaldns.NewConfig()
	cfg.WebhookProviderURL = hookSrv.URL
	cfg.TXTOwnerID = "compat"
	cfg.TXTPrefix = txtPrefix
	cfg.ManagedDNSRecordTypes = managed
	client, err := webhookclient.New(context.Background(), cfg, nil)
	if err != nil {
		t.Fatalf("external-dns webhook client: %v", err)
	}
	reg, err := txt.New(cfg, client)
	if err != nil {
		t.Fatal(err)
	}
	src := &staticSource{}
	return &harness{logs: logs, api: api, src: src, ctrl: &controller.Controller{
		Source:             src,
		Registry:           reg,
		Policy:             &plan.SyncPolicy{},
		Interval:           time.Minute,
		DomainFilter:       endpoint.NewDomainFilter(nil),
		ManagedRecordTypes: cfg.ManagedDNSRecordTypes,
	}}
}

func eq(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func eqOwner(t *testing.T, got, want []string) {
	t.Helper()
	for i, s := range got {
		got[i] = strings.Replace(s, "heritage=external-dns,external-dns/owner=compat", "OWNER", 1)
	}
	eq(t, got, want)
}

var (
	seedMail  = map[string]any{"id": "seed1", "name": "mail", "type": "A", "value": "192.0.2.99", "ttl": 3600}
	seedDmarc = map[string]any{"id": "seed2", "name": "_dmarc", "type": "TXT", "value": "v=DMARC1; p=none", "ttl": 3600}
	seedSPF   = map[string]any{"id": "seed3", "name": "@", "type": "TXT", "value": "v=spf1 -all", "ttl": 3600}
)

func TestExternalDNSAgainstWebhook(t *testing.T) {
	managed := []string{endpoint.RecordTypeA, endpoint.RecordTypeAAAA, endpoint.RecordTypeCNAME, endpoint.RecordTypeTXT, endpoint.RecordTypeMX}
	h := newHarness(t, "extdns-%{record_type}.", managed, seedMail, seedDmarc)
	ctx := context.Background()

	h.src.set(
		endpoint.NewEndpoint("example.de", endpoint.RecordTypeA, "192.0.2.1"),
		endpoint.NewEndpoint("app.example.de", endpoint.RecordTypeA, "192.0.2.10", "192.0.2.11"),
		endpoint.NewEndpointWithTTL("www.example.de", endpoint.RecordTypeCNAME, 60, "app.example.de"),
		endpoint.NewEndpoint("txt.example.de", endpoint.RecordTypeTXT, "hello world"),
		endpoint.NewEndpoint("example.de", endpoint.RecordTypeMX, "10 mx.example.de"),
	)
	if err := h.ctrl.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	eqOwner(t, h.api.state("d1"), []string{
		"@ A 192.0.2.1",
		"@ MX mx.example.de prio=10",
		"_dmarc TXT v=DMARC1; p=none",
		"app A 192.0.2.10",
		"app A 192.0.2.11",
		"extdns-a TXT OWNER",
		"extdns-a.app TXT OWNER",
		"extdns-cname.www TXT OWNER",
		"extdns-mx TXT OWNER",
		"extdns-txt.txt TXT OWNER",
		"mail A 192.0.2.99",
		"txt TXT hello world",
		"www CNAME app.example.de",
	})

	// A second sync with the same desired state must not write anything:
	// what Records returns compares equal to what external-dns wants.
	before := h.api.writeCount()
	if err := h.ctrl.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if n := h.api.writeCount() - before; n != 0 {
		t.Fatalf("steady state wrote %d records: %v", n, h.api.state("d1"))
	}

	// Change a record set and drop one endpoint.
	h.src.set(
		endpoint.NewEndpoint("example.de", endpoint.RecordTypeA, "192.0.2.1"),
		endpoint.NewEndpoint("app.example.de", endpoint.RecordTypeA, "192.0.2.12"),
		endpoint.NewEndpoint("txt.example.de", endpoint.RecordTypeTXT, "hello world"),
		endpoint.NewEndpoint("example.de", endpoint.RecordTypeMX, "10 mx.example.de"),
	)
	if err := h.ctrl.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(h.api.state("d1"), "\n")
	for _, want := range []string{"app A 192.0.2.12", "mail A 192.0.2.99", "_dmarc TXT v=DMARC1; p=none"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in\n%s", want, joined)
		}
	}
	for _, gone := range []string{"192.0.2.10", "192.0.2.11", "www CNAME", "extdns-cname.www"} {
		if strings.Contains(joined, gone) {
			t.Fatalf("%q should be gone:\n%s", gone, joined)
		}
	}
	before = h.api.writeCount()
	if err := h.ctrl.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if n := h.api.writeCount() - before; n != 0 {
		t.Fatalf("steady state after update wrote %d records", n)
	}

	// external-dns never touches records it does not own.
	h.src.set()
	if err := h.ctrl.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	eq(t, h.api.state("d1"), []string{"_dmarc TXT v=DMARC1; p=none", "mail A 192.0.2.99"})
}

// external-dns creates nothing at a name that already has a record of a
// managed type it does not own. With the default managed types (A, AAAA,
// CNAME) the usual SPF/MX records at the apex do not block an apex A record;
// with TXT managed, they do (external-dns behaviour, documented in README).
func TestUnownedApexRecords(t *testing.T) {
	ctx := context.Background()
	apex := endpoint.NewEndpoint("example.de", endpoint.RecordTypeA, "192.0.2.1")

	h := newHarness(t, "extdns-%{record_type}.", defaultTypes, seedSPF)
	h.src.set(apex)
	if err := h.ctrl.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	eqOwner(t, h.api.state("d1"), []string{"@ A 192.0.2.1", "@ TXT v=spf1 -all", "extdns-a TXT OWNER"})

	h = newHarness(t, "extdns-%{record_type}.", append(defaultTypes, endpoint.RecordTypeTXT), seedSPF)
	h.src.set(apex)
	if err := h.ctrl.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	eq(t, h.api.state("d1"), []string{"@ TXT v=spf1 -all"})
}

func TestApexWithoutTxtPrefixFailsLoudly(t *testing.T) {
	h := newHarness(t, "", defaultTypes, seedMail)
	h.src.set(endpoint.NewEndpoint("example.de", endpoint.RecordTypeA, "192.0.2.1"))
	before := h.api.writeCount()
	err := h.ctrl.RunOnce(context.Background())
	if err == nil {
		t.Fatal("expected an error for the apex ownership record outside the zone")
	}
	// external-dns only reports the status code; the reason is in the
	// webhook's log.
	if !strings.Contains(h.logs.String(), "--txt-prefix=extdns-%{record_type}.") {
		t.Fatalf("webhook log should explain --txt-prefix:\n%s", h.logs.String())
	}
	if h.api.writeCount() != before {
		t.Fatalf("nothing may be written: %v", h.api.state("d1"))
	}
}

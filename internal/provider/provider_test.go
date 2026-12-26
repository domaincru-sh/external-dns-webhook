package provider

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/domaincru-sh/external-dns-webhook/internal/domaincrush"
	"github.com/domaincru-sh/external-dns-webhook/internal/webhook"
)

// fakeAPI is an in-memory domaincrush account.
type fakeAPI struct {
	mu               sync.Mutex
	domains          []domaincrush.Domain
	records          map[string][]domaincrush.Record // domain ID -> records
	nextID           int
	writes           []string
	listDomainsCalls int
}

func newFakeAPI(domains ...string) *fakeAPI {
	f := &fakeAPI{records: map[string][]domaincrush.Record{}}
	for i, d := range domains {
		f.domains = append(f.domains, domaincrush.Domain{ID: fmt.Sprintf("d%d", i+1), Name: d, Active: true})
	}
	return f
}

func (f *fakeAPI) seed(domainID string, recs ...domaincrush.Record) {
	for _, r := range recs {
		f.nextID++
		r.ID = fmt.Sprintf("r%d", f.nextID)
		f.records[domainID] = append(f.records[domainID], r)
	}
}

func (f *fakeAPI) ListDomains(context.Context) ([]domaincrush.Domain, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listDomainsCalls++
	return append([]domaincrush.Domain(nil), f.domains...), nil
}

func (f *fakeAPI) ListRecords(_ context.Context, id string) ([]domaincrush.Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]domaincrush.Record(nil), f.records[id]...), nil
}

func (f *fakeAPI) CreateRecord(_ context.Context, id string, r domaincrush.Record) (domaincrush.Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	r.ID = fmt.Sprintf("r%d", f.nextID)
	f.records[id] = append(f.records[id], r)
	f.writes = append(f.writes, "create "+fmtRec(r))
	return r, nil
}

func (f *fakeAPI) UpdateRecord(_ context.Context, id string, r domaincrush.Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, old := range f.records[id] {
		if old.ID == r.ID {
			f.records[id][i] = r
			f.writes = append(f.writes, "update "+fmtRec(r))
			return nil
		}
	}
	return &domaincrush.APIError{Status: 404}
}

func (f *fakeAPI) DeleteRecord(_ context.Context, id, recID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, old := range f.records[id] {
		if old.ID == recID {
			f.records[id] = append(f.records[id][:i], f.records[id][i+1:]...)
			f.writes = append(f.writes, "delete "+fmtRec(old))
			return nil
		}
	}
	return &domaincrush.APIError{Status: 404}
}

func fmtRec(r domaincrush.Record) string {
	s := fmt.Sprintf("%s %s %s ttl=%d", r.Name, r.Type, r.Value, r.TTL)
	if r.Priority != nil {
		s += fmt.Sprintf(" prio=%d", *r.Priority)
	}
	return s
}

// state returns the records of a domain as sorted strings.
func (f *fakeAPI) state(id string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.records[id] {
		out = append(out, fmtRec(r))
	}
	sort.Strings(out)
	return out
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func intp(i int) *int { return &i }

func eq(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func TestRecordsGroupsRecordSets(t *testing.T) {
	api := newFakeAPI("example.de", "sub.example.de", "other.com")
	api.domains = append(api.domains, domaincrush.Domain{ID: "gone", Name: "cancelled.de", Active: false})
	api.seed("d1",
		domaincrush.Record{Name: "@", Type: "A", Value: "192.0.2.2", TTL: 300},
		domaincrush.Record{Name: "@", Type: "A", Value: "192.0.2.1", TTL: 300},
		domaincrush.Record{Name: "www", Type: "CNAME", Value: "example.de.", TTL: 60},
		domaincrush.Record{Name: "@", Type: "MX", Value: "mx.example.de", TTL: 3600, Priority: intp(20)},
		domaincrush.Record{Name: "_sip._tcp", Type: "SRV", Value: "5 5060 sip.example.de", TTL: 3600, Priority: intp(10)},
		domaincrush.Record{Name: "@", Type: "TXT", Value: `"v=spf1 -all"`, TTL: 3600},
		domaincrush.Record{Name: "@", Type: "CAA", Value: `0 issue "x"`, TTL: 3600},
	)
	api.seed("d2", domaincrush.Record{Name: "api", Type: "AAAA", Value: "2001:db8::1", TTL: 120})
	api.seed("gone", domaincrush.Record{Name: "@", Type: "A", Value: "192.0.2.9"})

	p := New(api, Config{DomainFilter: []string{"example.de"}}, quiet())
	eps, err := p.Records(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, ep := range eps {
		got = append(got, fmt.Sprintf("%s %s %d %s", ep.DNSName, ep.RecordType, ep.RecordTTL, strings.Join(ep.Targets, "|")))
	}
	sort.Strings(got)
	eq(t, got, []string{
		"_sip._tcp.example.de SRV 3600 10 5 5060 sip.example.de",
		"api.sub.example.de AAAA 120 2001:db8::1",
		"example.de A 300 192.0.2.1|192.0.2.2",
		"example.de MX 3600 20 mx.example.de",
		"example.de TXT 3600 v=spf1 -all",
		"www.example.de CNAME 60 example.de",
	})
}

func TestApplyChangesCreateUpdateDelete(t *testing.T) {
	api := newFakeAPI("example.de")
	api.seed("d1",
		domaincrush.Record{Name: "app", Type: "A", Value: "192.0.2.1", TTL: 300},
		domaincrush.Record{Name: "app", Type: "A", Value: "192.0.2.2", TTL: 300},
		domaincrush.Record{Name: "old", Type: "CNAME", Value: "lb.example.net", TTL: 300},
		domaincrush.Record{Name: "keep", Type: "A", Value: "192.0.2.50", TTL: 3600},
	)
	p := New(api, Config{}, quiet())
	err := p.ApplyChanges(context.Background(), &webhook.Changes{
		Create: []*webhook.Endpoint{
			{DNSName: "new.example.de", RecordType: "A", Targets: []string{"198.51.100.7"}, RecordTTL: 60},
			{DNSName: "extdns-a.new.example.de", RecordType: "TXT", Targets: []string{`"heritage=external-dns,external-dns/owner=k8s"`}},
			{DNSName: "example.de", RecordType: "MX", Targets: []string{"10 mx1.example.de.", "20 mx2.example.de"}},
			{DNSName: "_xmpp._tcp.example.de", RecordType: "SRV", Targets: []string{"0 5 5222 xmpp.example.de."}},
		},
		UpdateOld: []*webhook.Endpoint{{DNSName: "app.example.de", RecordType: "A", Targets: []string{"192.0.2.1", "192.0.2.2"}, RecordTTL: 300}},
		UpdateNew: []*webhook.Endpoint{{DNSName: "app.example.de", RecordType: "A", Targets: []string{"192.0.2.2", "192.0.2.3"}, RecordTTL: 120}},
		Delete:    []*webhook.Endpoint{{DNSName: "OLD.example.de.", RecordType: "CNAME", Targets: []string{"lb.example.net."}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	eq(t, api.state("d1"), []string{
		"@ MX mx1.example.de ttl=300 prio=10",
		"@ MX mx2.example.de ttl=300 prio=20",
		"_xmpp._tcp SRV 5 5222 xmpp.example.de ttl=300 prio=0",
		"app A 192.0.2.2 ttl=120",
		"app A 192.0.2.3 ttl=120",
		"extdns-a.new TXT heritage=external-dns,external-dns/owner=k8s ttl=300",
		"keep A 192.0.2.50 ttl=3600",
		"new A 198.51.100.7 ttl=60",
	})

	// Records() reads back what external-dns wrote: same targets.
	eps, err := p.Records(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, ep := range eps {
		if ep.DNSName == "example.de" && ep.RecordType == "MX" {
			eq(t, ep.Targets, []string{"10 mx1.example.de", "20 mx2.example.de"})
		}
		if ep.DNSName == "_xmpp._tcp.example.de" {
			eq(t, ep.Targets, []string{"0 5 5222 xmpp.example.de"})
		}
	}
}

func TestApplyChangesIsIdempotent(t *testing.T) {
	api := newFakeAPI("example.de")
	p := New(api, Config{}, quiet())
	ch := &webhook.Changes{
		Create: []*webhook.Endpoint{{DNSName: "a.example.de", RecordType: "A", Targets: []string{"192.0.2.1", "192.0.2.2"}}},
	}
	for i := 0; i < 3; i++ {
		if err := p.ApplyChanges(context.Background(), ch); err != nil {
			t.Fatal(err)
		}
	}
	eq(t, api.state("d1"), []string{"a A 192.0.2.1 ttl=300", "a A 192.0.2.2 ttl=300"})

	del := &webhook.Changes{Delete: []*webhook.Endpoint{{DNSName: "a.example.de", RecordType: "A", Targets: []string{"192.0.2.1", "192.0.2.2"}}}}
	for i := 0; i < 2; i++ {
		if err := p.ApplyChanges(context.Background(), del); err != nil {
			t.Fatal(err)
		}
	}
	eq(t, api.state("d1"), nil)
}

func TestApplyChangesUpdateRemovesDuplicates(t *testing.T) {
	api := newFakeAPI("example.de")
	api.seed("d1",
		domaincrush.Record{Name: "x", Type: "A", Value: "192.0.2.1", TTL: 300},
		domaincrush.Record{Name: "x", Type: "A", Value: "192.0.2.1", TTL: 300},
	)
	p := New(api, Config{}, quiet())
	err := p.ApplyChanges(context.Background(), &webhook.Changes{
		UpdateNew: []*webhook.Endpoint{{DNSName: "x.example.de", RecordType: "A", Targets: []string{"192.0.2.1"}, RecordTTL: 300}},
	})
	if err != nil {
		t.Fatal(err)
	}
	eq(t, api.state("d1"), []string{"x A 192.0.2.1 ttl=300"})
}

func TestApplyChangesValidatesBeforeWriting(t *testing.T) {
	cases := map[string]*webhook.Endpoint{
		"outside zones":    {DNSName: "a-example.de", RecordType: "TXT", Targets: []string{`"heritage=external-dns"`}},
		"unsupported type": {DNSName: "x.example.de", RecordType: "CAA", Targets: []string{`0 issue "le"`}},
		"bad address":      {DNSName: "x.example.de", RecordType: "A", Targets: []string{"2001:db8::1"}},
		"bad mx":           {DNSName: "example.de", RecordType: "MX", Targets: []string{"mx.example.de"}},
		"domain filter":    {DNSName: "x.other.com", RecordType: "A", Targets: []string{"192.0.2.1"}},
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			api := newFakeAPI("example.de", "other.com")
			p := New(api, Config{DomainFilter: []string{"example.de"}}, quiet())
			err := p.ApplyChanges(context.Background(), &webhook.Changes{
				Create: []*webhook.Endpoint{
					{DNSName: "fine.example.de", RecordType: "A", Targets: []string{"192.0.2.1"}},
					bad,
				},
			})
			if err == nil {
				t.Fatal("expected an error")
			}
			if len(api.writes) != 0 {
				t.Fatalf("nothing may be written, got %v", api.writes)
			}
			if name == "outside zones" && !strings.Contains(err.Error(), "--txt-prefix") {
				t.Fatalf("apex TXT error should explain --txt-prefix: %v", err)
			}
		})
	}
}

func TestApplyChangesRefreshesZonesForNewDomain(t *testing.T) {
	api := newFakeAPI("example.de")
	p := New(api, Config{}, quiet())
	if _, err := p.Records(context.Background()); err != nil {
		t.Fatal(err)
	}
	api.mu.Lock()
	api.domains = append(api.domains, domaincrush.Domain{ID: "d9", Name: "neu.de", Active: true})
	api.mu.Unlock()
	err := p.ApplyChanges(context.Background(), &webhook.Changes{
		Create: []*webhook.Endpoint{{DNSName: "www.neu.de", RecordType: "A", Targets: []string{"192.0.2.1"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	eq(t, api.state("d9"), []string{"www A 192.0.2.1 ttl=300"})
}

func TestMostSpecificZoneWins(t *testing.T) {
	api := newFakeAPI("example.de", "sub.example.de")
	p := New(api, Config{}, quiet())
	err := p.ApplyChanges(context.Background(), &webhook.Changes{
		Create: []*webhook.Endpoint{
			{DNSName: "sub.example.de", RecordType: "A", Targets: []string{"192.0.2.1"}},
			{DNSName: "x.sub.example.de", RecordType: "A", Targets: []string{"192.0.2.2"}},
			{DNSName: "y.example.de", RecordType: "A", Targets: []string{"192.0.2.3"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	eq(t, api.state("d1"), []string{"y A 192.0.2.3 ttl=300"})
	eq(t, api.state("d2"), []string{"@ A 192.0.2.1 ttl=300", "x A 192.0.2.2 ttl=300"})
}

func TestDryRunWritesNothing(t *testing.T) {
	api := newFakeAPI("example.de")
	api.seed("d1", domaincrush.Record{Name: "x", Type: "A", Value: "192.0.2.1", TTL: 300})
	p := New(api, Config{DryRun: true}, quiet())
	err := p.ApplyChanges(context.Background(), &webhook.Changes{
		Create: []*webhook.Endpoint{{DNSName: "y.example.de", RecordType: "A", Targets: []string{"192.0.2.2"}}},
		Delete: []*webhook.Endpoint{{DNSName: "x.example.de", RecordType: "A", Targets: []string{"192.0.2.1"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(api.writes) != 0 {
		t.Fatalf("dry run wrote %v", api.writes)
	}
}

func TestAdjustEndpoints(t *testing.T) {
	p := New(newFakeAPI(), Config{DefaultTTL: 600}, quiet())
	out, err := p.AdjustEndpoints([]*webhook.Endpoint{
		{DNSName: "a.example.de", RecordType: "A", Targets: []string{"192.0.2.1"}},
		{DNSName: "t.example.de", RecordType: "txt", Targets: []string{`"hello"`}, RecordTTL: 30},
		{DNSName: "c.example.de", RecordType: "CNAME", Targets: []string{"lb.example.net."}},
		{DNSName: "x.example.de", RecordType: "CAA", Targets: []string{`0 issue "le"`}},
		nil,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 3 {
		t.Fatalf("want 3 endpoints (CAA dropped), got %d", len(out))
	}
	if out[0].RecordTTL != 600 || out[1].RecordTTL != 30 {
		t.Fatalf("ttl: %d %d", out[0].RecordTTL, out[1].RecordTTL)
	}
	if out[1].RecordType != "TXT" || out[1].Targets[0] != "hello" {
		t.Fatalf("txt: %+v", out[1])
	}
	if out[2].Targets[0] != "lb.example.net" {
		t.Fatalf("cname: %+v", out[2])
	}
}

func TestZoneCache(t *testing.T) {
	api := newFakeAPI("example.de")
	p := New(api, Config{}, quiet())
	for i := 0; i < 3; i++ {
		if _, err := p.Records(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if api.listDomainsCalls != 1 {
		t.Fatalf("domain list should be cached, got %d calls", api.listDomainsCalls)
	}
	if !p.Ready() {
		t.Fatal("ready after first load")
	}
}

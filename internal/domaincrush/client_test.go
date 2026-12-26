package domaincrush

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testClient(t *testing.T, h http.HandlerFunc) (*Client, *[]time.Duration) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c := NewClient(srv.URL+"/v1/", "dcr_test", "test-agent")
	var slept []time.Duration
	c.sleep = func(_ context.Context, d time.Duration) error { slept = append(slept, d); return nil }
	return c, &slept
}

func TestListDomainsPaginatesAndAuthenticates(t *testing.T) {
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer dcr_test" || r.Header.Get("User-Agent") != "test-agent" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/v1/domains" || r.URL.Query().Get("limit") != "100" {
			t.Errorf("unexpected request %s", r.URL)
		}
		n := 100
		if r.URL.Query().Get("page") == "2" {
			n = 3
		}
		var ds []map[string]any
		for i := 0; i < n; i++ {
			ds = append(ds, map[string]any{"id": fmt.Sprintf("%s-%d", r.URL.Query().Get("page"), i), "service_name": "d.de", "active": true})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"domains": ds})
	})
	got, err := c.ListDomains(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 103 || got[102].ID != "2-2" || !got[0].Active || got[0].Name != "d.de" {
		t.Fatalf("got %d domains: %+v", len(got), got[len(got)-1])
	}
}

func TestRecordCRUD(t *testing.T) {
	var seen []string
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		body := map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		seen = append(seen, r.Method+" "+r.URL.Path)
		switch r.Method {
		case http.MethodGet:
			_, _ = w.Write([]byte(`{"records":[{"id":"r1","type":"MX","name":"@","value":"mx.example.de","ttl":3600,"priority":10}]}`))
		case http.MethodPost:
			if _, ok := body["id"]; ok {
				t.Error("create must not send an id")
			}
			body["id"] = "r2"
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(body)
		case http.MethodPut:
			_ = json.NewEncoder(w).Encode(body)
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		}
	})
	ctx := context.Background()
	recs, err := c.ListRecords(ctx, "dom 1")
	if err != nil || len(recs) != 1 || *recs[0].Priority != 10 {
		t.Fatalf("list: %v %+v", err, recs)
	}
	created, err := c.CreateRecord(ctx, "dom1", Record{ID: "x", Type: "A", Name: "www", Value: "192.0.2.1", TTL: 300})
	if err != nil || created.ID != "r2" {
		t.Fatalf("create: %v %+v", err, created)
	}
	if err := c.UpdateRecord(ctx, "dom1", Record{ID: "r2", Type: "A", Name: "www", Value: "192.0.2.2"}); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteRecord(ctx, "dom1", "r2"); err != nil {
		t.Fatal(err)
	}
	want := "GET /v1/domains/dom 1/dns,POST /v1/domains/dom1/dns,PUT /v1/domains/dom1/dns/r2,DELETE /v1/domains/dom1/dns/r2"
	if strings.Join(seen, ",") != want {
		t.Fatalf("requests: %v", seen)
	}
}

func TestRetriesRateLimitWithRetryAfter(t *testing.T) {
	var calls atomic.Int32
	c, slept := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"r1"}`))
	})
	if _, err := c.CreateRecord(context.Background(), "d", Record{Type: "A", Name: "x", Value: "192.0.2.1"}); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 || len(*slept) != 2 || (*slept)[0] != 7*time.Second {
		t.Fatalf("calls=%d slept=%v", calls.Load(), *slept)
	}
}

func TestWritesAreNotRetriedOnServerError(t *testing.T) {
	var calls atomic.Int32
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	})
	if _, err := c.CreateRecord(context.Background(), "d", Record{Type: "A"}); err == nil {
		t.Fatal("want error")
	}
	if calls.Load() != 1 {
		t.Fatalf("a POST that may have been applied must not be retried, calls=%d", calls.Load())
	}
	calls.Store(0)
	if _, err := c.ListRecords(context.Background(), "d"); err == nil {
		t.Fatal("want error")
	}
	if calls.Load() != 6 {
		t.Fatalf("GET retries: calls=%d", calls.Load())
	}
}

func TestErrors(t *testing.T) {
	status := http.StatusForbidden
	c, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		switch status {
		case http.StatusForbidden:
			_, _ = w.Write([]byte(`{"error":"insufficient_scope","message":"kein Scope dns"}`))
		case http.StatusNotFound:
			_, _ = w.Write([]byte(`{"error":"not_found","message":"DNS record not found"}`))
		}
	})
	_, err := c.ListDomains(context.Background())
	if err == nil || !strings.Contains(err.Error(), `needs the "dns" scope`) {
		t.Fatalf("403: %v", err)
	}
	status = http.StatusUnauthorized
	_, err = c.ListDomains(context.Background())
	if err == nil || !strings.Contains(err.Error(), "DOMAINCRUSH_API_TOKEN") {
		t.Fatalf("401: %v", err)
	}
	status = http.StatusNotFound
	if err := c.DeleteRecord(context.Background(), "d", "r"); !IsNotFound(err) {
		t.Fatalf("404: %v", err)
	}
}

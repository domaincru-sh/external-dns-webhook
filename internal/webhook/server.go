package webhook

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
)

// Provider is what the webhook serves.
type Provider interface {
	DomainFilter() DomainFilter
	Records(ctx context.Context) ([]*Endpoint, error)
	ApplyChanges(ctx context.Context, changes *Changes) error
	AdjustEndpoints(endpoints []*Endpoint) ([]*Endpoint, error)
}

// maxBody limits request bodies (external-dns sends whole change sets).
const maxBody = 16 << 20

// Handler returns the webhook API: GET / (negotiation), GET/POST /records,
// POST /adjustendpoints. It must only be reachable by external-dns (bind it
// to localhost in the external-dns pod).
func Handler(p Provider, log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, log, http.StatusOK, p.DomainFilter())
	})
	mux.HandleFunc("GET /records", func(w http.ResponseWriter, r *http.Request) {
		eps, err := p.Records(r.Context())
		if err != nil {
			log.Error("records failed", "err", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if eps == nil {
			eps = []*Endpoint{}
		}
		writeJSON(w, log, http.StatusOK, eps)
	})
	mux.HandleFunc("POST /records", func(w http.ResponseWriter, r *http.Request) {
		var changes Changes
		if !readJSON(w, r, log, &changes) {
			return
		}
		// Detached from the request: external-dns may give up waiting (its
		// write timeout), but a started change set is finished, so the zone
		// is not left half-changed. The next sync sees the result.
		ctx := context.WithoutCancel(r.Context())
		if err := p.ApplyChanges(ctx, &changes); err != nil {
			log.Error("apply changes failed", "err", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /adjustendpoints", func(w http.ResponseWriter, r *http.Request) {
		var eps []*Endpoint
		if !readJSON(w, r, log, &eps) {
			return
		}
		out, err := p.AdjustEndpoints(eps)
		if err != nil {
			log.Error("adjust endpoints failed", "err", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if out == nil {
			out = []*Endpoint{}
		}
		writeJSON(w, log, http.StatusOK, out)
	})
	return mux
}

func readJSON(w http.ResponseWriter, r *http.Request, log *slog.Logger, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		status := http.StatusBadRequest
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		log.Warn("bad webhook request", "path", r.URL.Path, "err", err)
		http.Error(w, "invalid request body", status)
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, log *slog.Logger, status int, v any) {
	w.Header().Set("Content-Type", MediaType)
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Warn("write response failed", "err", err)
	}
}

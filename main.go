// Command external-dns-webhook is an external-dns webhook provider for
// domaincrush (https://domaincru.sh). It runs as a sidecar of external-dns
// and manages the DNS records of the account's domains through the
// domaincrush API.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/domaincru-sh/external-dns-webhook/internal/domaincrush"
	"github.com/domaincru-sh/external-dns-webhook/internal/provider"
	"github.com/domaincru-sh/external-dns-webhook/internal/webhook"
)

// version is set at build time (-ldflags "-X main.version=…").
var version = "dev"

type config struct {
	apiURL       string
	token        string
	webhookAddr  string
	healthAddr   string
	domainFilter []string
	exclude      []string
	defaultTTL   int64
	zoneCacheTTL time.Duration
	dryRun       bool
	logLevel     slog.Level
	logJSON      bool
}

func loadConfig(getenv func(string) string) (config, error) {
	c := config{
		apiURL:       envOr(getenv, "DOMAINCRUSH_API_URL", domaincrush.DefaultBaseURL),
		token:        strings.TrimSpace(getenv("DOMAINCRUSH_API_TOKEN")),
		webhookAddr:  envOr(getenv, "WEBHOOK_ADDR", "127.0.0.1:8888"),
		healthAddr:   envOr(getenv, "HEALTH_ADDR", ":8080"),
		domainFilter: splitList(getenv("DOMAIN_FILTER")),
		exclude:      splitList(getenv("EXCLUDE_DOMAINS")),
		logJSON:      strings.EqualFold(getenv("LOG_FORMAT"), "json"),
	}
	if c.token == "" {
		return c, errors.New("DOMAINCRUSH_API_TOKEN is required (an API token with the \"dns\" scope, see https://domaincru.sh/dashboard/api-tokens)")
	}
	if !strings.HasPrefix(c.token, "dcr_") {
		return c, errors.New("DOMAINCRUSH_API_TOKEN must be a personal API token (dcr_…)")
	}
	var err error
	if c.defaultTTL, err = strconv.ParseInt(envOr(getenv, "DEFAULT_TTL", "300"), 10, 64); err != nil || c.defaultTTL < 1 {
		return c, fmt.Errorf("DEFAULT_TTL must be a positive number of seconds")
	}
	if c.zoneCacheTTL, err = time.ParseDuration(envOr(getenv, "ZONE_CACHE_TTL", "5m")); err != nil || c.zoneCacheTTL <= 0 {
		return c, fmt.Errorf("ZONE_CACHE_TTL must be a positive duration such as 5m")
	}
	if v := getenv("DRY_RUN"); v != "" {
		if c.dryRun, err = strconv.ParseBool(v); err != nil {
			return c, fmt.Errorf("DRY_RUN must be true or false")
		}
	}
	if err := c.logLevel.UnmarshalText([]byte(envOr(getenv, "LOG_LEVEL", "info"))); err != nil {
		return c, fmt.Errorf("LOG_LEVEL must be debug, info, warn or error")
	}
	return c, nil
}

func envOr(getenv func(string) string, key, def string) string {
	if v := strings.TrimSpace(getenv(key)); v != "" {
		return v
	}
	return def
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		out = append(out, f)
	}
	return out
}

func main() {
	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "external-dns-webhook:", err)
		os.Exit(2)
	}
	opts := &slog.HandlerOptions{Level: cfg.logLevel}
	var log *slog.Logger
	if cfg.logJSON {
		log = slog.New(slog.NewJSONHandler(os.Stdout, opts))
	} else {
		log = slog.New(slog.NewTextHandler(os.Stdout, opts))
	}

	api := domaincrush.NewClient(cfg.apiURL, cfg.token, "domaincrush-external-dns-webhook/"+version)
	p := provider.New(api, provider.Config{
		DomainFilter:   cfg.domainFilter,
		ExcludeDomains: cfg.exclude,
		DefaultTTL:     cfg.defaultTTL,
		ZoneCacheTTL:   cfg.zoneCacheTTL,
		DryRun:         cfg.dryRun,
	}, log)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	health := http.NewServeMux()
	health.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	health.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !p.Ready() {
			http.Error(w, "domain list not loaded yet", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})

	servers := []*http.Server{
		{Addr: cfg.webhookAddr, Handler: webhook.Handler(p, log), ReadHeaderTimeout: 10 * time.Second},
		{Addr: cfg.healthAddr, Handler: health, ReadHeaderTimeout: 10 * time.Second},
	}
	errc := make(chan error, len(servers))
	for _, s := range servers {
		go func(s *http.Server) {
			if err := s.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errc <- fmt.Errorf("listen %s: %w", s.Addr, err)
			}
		}(s)
	}
	log.Info("domaincrush external-dns webhook started", "version", version, "webhook", cfg.webhookAddr,
		"health", cfg.healthAddr, "api", cfg.apiURL, "domainFilter", cfg.domainFilter, "dryRun", cfg.dryRun)

	// Load the domain list once, so the token is checked at start-up and
	// /readyz turns ready. Failures are logged; external-dns retries anyway.
	go func() {
		for {
			if _, err := p.Records(ctx); err == nil {
				return
			} else if ctx.Err() == nil {
				log.Error("cannot read domains from the domaincrush API", "err", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(30 * time.Second):
			}
		}
	}()

	select {
	case <-ctx.Done():
	case err := <-errc:
		log.Error("server failed", "err", err)
		stop()
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(shutdown)
	}
	log.Info("stopped")
}

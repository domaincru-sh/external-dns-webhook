// Package domaincrush is a small client for the domaincrush REST API
// (https://api.domaincru.sh/v1): the domain list and the DNS records of a
// domain, authenticated with a personal API token that has the "dns" scope.
package domaincrush

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// DefaultBaseURL is the public API.
const DefaultBaseURL = "https://api.domaincru.sh/v1"

// Domain is one domain of the account.
type Domain struct {
	ID     string `json:"id"`
	Name   string `json:"service_name"`
	Active bool   `json:"active"`
}

// Record is one DNS record of a domain. Name is relative to the domain ("@"
// for the apex). For MX and SRV the priority is a separate field; the SRV
// value is "weight port target".
type Record struct {
	ID       string `json:"id,omitempty"`
	Type     string `json:"type"`
	Name     string `json:"name"`
	Value    string `json:"value"`
	TTL      int    `json:"ttl,omitempty"`
	Priority *int   `json:"priority,omitempty"`
}

// APIError is a non-2xx answer of the API.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	msg := e.Message
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	switch {
	case e.Status == http.StatusUnauthorized:
		return fmt.Sprintf("domaincrush API: %d %s (is DOMAINCRUSH_API_TOKEN valid and not revoked or expired?)", e.Status, msg)
	case e.Status == http.StatusForbidden && e.Code == "insufficient_scope":
		return fmt.Sprintf("domaincrush API: %d %s (the token needs the \"dns\" scope)", e.Status, msg)
	}
	return fmt.Sprintf("domaincrush API: %d %s", e.Status, msg)
}

// IsNotFound reports whether err is a 404 of the API.
func IsNotFound(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == http.StatusNotFound
}

// Client talks to the API. It is safe for concurrent use.
type Client struct {
	baseURL    string
	token      string
	userAgent  string
	http       *http.Client
	maxRetries int
	// sleep waits between retries; replaced in tests.
	sleep func(ctx context.Context, d time.Duration) error
}

// NewClient creates a client. baseURL defaults to DefaultBaseURL.
func NewClient(baseURL, token, userAgent string) *Client {
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	return &Client{
		baseURL:    strings.TrimSuffix(baseURL, "/"),
		token:      token,
		userAgent:  userAgent,
		http:       &http.Client{Timeout: 30 * time.Second},
		maxRetries: 5,
		sleep:      sleepCtx,
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// ListDomains returns all domains of the account (all pages).
func (c *Client) ListDomains(ctx context.Context) ([]Domain, error) {
	const limit = 100
	var out []Domain
	for page := 1; ; page++ {
		var resp struct {
			Domains []Domain `json:"domains"`
		}
		q := url.Values{"page": {strconv.Itoa(page)}, "limit": {strconv.Itoa(limit)}}
		if err := c.do(ctx, http.MethodGet, "/domains?"+q.Encode(), nil, &resp); err != nil {
			return nil, err
		}
		out = append(out, resp.Domains...)
		if len(resp.Domains) < limit {
			return out, nil
		}
	}
}

// ListRecords returns the DNS records of a domain.
func (c *Client) ListRecords(ctx context.Context, domainID string) ([]Record, error) {
	var resp struct {
		Records []Record `json:"records"`
	}
	if err := c.do(ctx, http.MethodGet, "/domains/"+url.PathEscape(domainID)+"/dns", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Records, nil
}

// CreateRecord creates a DNS record and returns it with its ID.
func (c *Client) CreateRecord(ctx context.Context, domainID string, r Record) (Record, error) {
	r.ID = ""
	var out Record
	err := c.do(ctx, http.MethodPost, "/domains/"+url.PathEscape(domainID)+"/dns", r, &out)
	return out, err
}

// UpdateRecord replaces a DNS record.
func (c *Client) UpdateRecord(ctx context.Context, domainID string, r Record) error {
	id := r.ID
	r.ID = ""
	return c.do(ctx, http.MethodPut, "/domains/"+url.PathEscape(domainID)+"/dns/"+url.PathEscape(id), r, nil)
}

// DeleteRecord deletes a DNS record.
func (c *Client) DeleteRecord(ctx context.Context, domainID, recordID string) error {
	return c.do(ctx, http.MethodDelete, "/domains/"+url.PathEscape(domainID)+"/dns/"+url.PathEscape(recordID), nil, nil)
}

// do sends one request. 429 and 5xx are retried with backoff (honouring
// Retry-After); writes are only retried when the API surely did not apply
// them (429) to avoid duplicate records.
func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return err
		}
	}
	backoff := time.Second
	for attempt := 0; ; attempt++ {
		var rdr io.Reader
		if payload != nil {
			rdr = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, rdr)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("Accept", "application/json")
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if c.userAgent != "" {
			req.Header.Set("User-Agent", c.userAgent)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			if method == http.MethodGet && attempt < c.maxRetries && ctx.Err() == nil {
				if err := c.sleep(ctx, backoff); err != nil {
					return err
				}
				backoff *= 2
				continue
			}
			return err
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		resp.Body.Close()
		if readErr != nil {
			return readErr
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if out != nil && len(data) > 0 {
				if err := json.Unmarshal(data, out); err != nil {
					return fmt.Errorf("domaincrush API: decode %s %s: %w", method, path, err)
				}
			}
			return nil
		}
		retryable := resp.StatusCode == http.StatusTooManyRequests ||
			(resp.StatusCode >= 500 && method == http.MethodGet)
		if retryable && attempt < c.maxRetries {
			wait := backoff
			if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
				wait = time.Duration(s) * time.Second
			}
			if wait > time.Minute {
				wait = time.Minute
			}
			if err := c.sleep(ctx, wait); err != nil {
				return err
			}
			backoff *= 2
			continue
		}
		apiErr := &APIError{Status: resp.StatusCode}
		var e struct {
			Error   any    `json:"error"`
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		if json.Unmarshal(data, &e) == nil {
			apiErr.Message = e.Message
			apiErr.Code = e.Code
			if s, ok := e.Error.(string); ok && apiErr.Code == "" {
				apiErr.Code = s
			}
		}
		return apiErr
	}
}

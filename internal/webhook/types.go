// Package webhook implements the external-dns webhook provider HTTP API
// (sigs.k8s.io/external-dns provider/webhook/api, protocol version 1).
//
// The types mirror the JSON of external-dns' endpoint.Endpoint, plan.Changes
// and endpoint.DomainFilter, so this module does not pull in external-dns and
// Kubernetes as dependencies.
package webhook

// MediaType is the content type of every webhook request and answer.
const MediaType = "application/external.dns.webhook+json;version=1"

// Endpoint is external-dns' endpoint.Endpoint.
type Endpoint struct {
	DNSName          string             `json:"dnsName,omitempty"`
	Targets          []string           `json:"targets,omitempty"`
	RecordType       string             `json:"recordType,omitempty"`
	SetIdentifier    string             `json:"setIdentifier,omitempty"`
	RecordTTL        int64              `json:"recordTTL,omitempty"`
	Labels           map[string]string  `json:"labels,omitempty"`
	ProviderSpecific []ProviderProperty `json:"providerSpecific,omitempty"`
}

// ProviderProperty is external-dns' endpoint.ProviderSpecificProperty.
type ProviderProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Changes is external-dns' plan.Changes.
type Changes struct {
	Create    []*Endpoint `json:"create,omitempty"`
	UpdateOld []*Endpoint `json:"updateOld,omitempty"`
	UpdateNew []*Endpoint `json:"updateNew,omitempty"`
	Delete    []*Endpoint `json:"delete,omitempty"`
}

// DomainFilter is the JSON form of external-dns' endpoint.DomainFilter.
type DomainFilter struct {
	Include []string `json:"include,omitempty"`
	Exclude []string `json:"exclude,omitempty"`
}

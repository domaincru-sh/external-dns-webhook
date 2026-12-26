// Package provider maps external-dns endpoints onto the DNS records of
// domaincrush domains.
//
// external-dns thinks in record sets (one name + type with several targets);
// domaincrush stores one record per value. A record set is therefore the
// group of records with the same name and type, and changes are applied as
// the difference between the current and the desired targets.
package provider

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/domaincru-sh/external-dns-webhook/internal/domaincrush"
	"github.com/domaincru-sh/external-dns-webhook/internal/webhook"
)

// API is the part of the domaincrush client the provider uses.
type API interface {
	ListDomains(ctx context.Context) ([]domaincrush.Domain, error)
	ListRecords(ctx context.Context, domainID string) ([]domaincrush.Record, error)
	CreateRecord(ctx context.Context, domainID string, r domaincrush.Record) (domaincrush.Record, error)
	UpdateRecord(ctx context.Context, domainID string, r domaincrush.Record) error
	DeleteRecord(ctx context.Context, domainID, recordID string) error
}

// Supported lists the record types domaincrush serves.
var Supported = map[string]bool{"A": true, "AAAA": true, "CNAME": true, "TXT": true, "MX": true, "SRV": true, "NS": true}

// Config configures the provider.
type Config struct {
	// DomainFilter limits the managed domains (and their subdomains). Empty:
	// every active domain of the account.
	DomainFilter []string
	// ExcludeDomains are never touched, even inside DomainFilter.
	ExcludeDomains []string
	// DefaultTTL is used for endpoints without a TTL (seconds, > 0).
	DefaultTTL int64
	// ZoneCacheTTL is how long the domain list is cached.
	ZoneCacheTTL time.Duration
	// DryRun logs changes instead of applying them.
	DryRun bool
}

// Provider implements webhook.Provider.
type Provider struct {
	api API
	cfg Config
	log *slog.Logger

	// apply serialises change sets: the API stores records per domain, and
	// two overlapping change sets would compute their diffs on stale state.
	apply sync.Mutex

	mu         sync.Mutex
	zones      []zone
	zonesAt    time.Time
	zonesReady bool
}

type zone struct {
	id   string
	name string // lower case, no trailing dot
}

// New creates a provider.
func New(api API, cfg Config, log *slog.Logger) *Provider {
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = 300
	}
	if cfg.ZoneCacheTTL <= 0 {
		cfg.ZoneCacheTTL = 5 * time.Minute
	}
	cfg.DomainFilter = normalizeNames(cfg.DomainFilter)
	cfg.ExcludeDomains = normalizeNames(cfg.ExcludeDomains)
	return &Provider{api: api, cfg: cfg, log: log}
}

func normalizeNames(in []string) []string {
	var out []string
	for _, n := range in {
		if n = normName(n); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// normName lower-cases a DNS name and drops the trailing dot.
func normName(n string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
}

// inDomain reports whether name is domain or one of its subdomains.
func inDomain(name, domain string) bool {
	return name == domain || strings.HasSuffix(name, "."+domain)
}

// Ready reports whether the domain list could be loaded at least once.
func (p *Provider) Ready() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.zonesReady
}

// DomainFilter is sent to external-dns at start-up. It is the configured
// filter, not the domain list, so domains bought later work without restart.
func (p *Provider) DomainFilter() webhook.DomainFilter {
	return webhook.DomainFilter{Include: p.cfg.DomainFilter, Exclude: p.cfg.ExcludeDomains}
}

// allowed reports whether name may be managed according to the filters.
func (p *Provider) allowed(name string) bool {
	for _, d := range p.cfg.ExcludeDomains {
		if inDomain(name, d) {
			return false
		}
	}
	if len(p.cfg.DomainFilter) == 0 {
		return true
	}
	for _, d := range p.cfg.DomainFilter {
		if inDomain(name, d) {
			return true
		}
	}
	return false
}

// zoneList returns the active domains that pass the filters (cached).
func (p *Provider) zoneList(ctx context.Context, refresh bool) ([]zone, error) {
	p.mu.Lock()
	if !refresh && p.zonesReady && time.Since(p.zonesAt) < p.cfg.ZoneCacheTTL {
		z := p.zones
		p.mu.Unlock()
		return z, nil
	}
	p.mu.Unlock()

	domains, err := p.api.ListDomains(ctx)
	if err != nil {
		return nil, err
	}
	var zones []zone
	for _, d := range domains {
		name := normName(d.Name)
		if !d.Active || name == "" || !p.zoneAllowed(name) {
			continue
		}
		zones = append(zones, zone{id: d.ID, name: name})
	}
	// Longest first, so the most specific zone wins in zoneFor.
	sort.Slice(zones, func(i, j int) bool { return len(zones[i].name) > len(zones[j].name) })

	p.mu.Lock()
	p.zones, p.zonesAt, p.zonesReady = zones, time.Now(), true
	p.mu.Unlock()
	return zones, nil
}

// zoneAllowed: a zone is managed if it overlaps the domain filter (the zone
// itself, a parent or a subdomain of a filter entry) and is not excluded.
func (p *Provider) zoneAllowed(name string) bool {
	for _, d := range p.cfg.ExcludeDomains {
		if inDomain(name, d) {
			return false
		}
	}
	if len(p.cfg.DomainFilter) == 0 {
		return true
	}
	for _, d := range p.cfg.DomainFilter {
		if inDomain(name, d) || inDomain(d, name) {
			return true
		}
	}
	return false
}

func zoneFor(zones []zone, name string) (zone, bool) {
	for _, z := range zones {
		if inDomain(name, z.name) {
			return z, true
		}
	}
	return zone{}, false
}

// relName turns an FQDN into the record name relative to its zone.
func relName(fqdn string, z zone) string {
	if fqdn == z.name {
		return "@"
	}
	return strings.TrimSuffix(fqdn, "."+z.name)
}

// absName turns a record name relative to zone into an FQDN.
func absName(name string, z zone) string {
	name = normName(name)
	if name == "" || name == "@" {
		return z.name
	}
	return name + "." + z.name
}

// Records returns every record set of the managed domains.
func (p *Provider) Records(ctx context.Context) ([]*webhook.Endpoint, error) {
	zones, err := p.zoneList(ctx, false)
	if err != nil {
		return nil, err
	}
	var out []*webhook.Endpoint
	for _, z := range zones {
		recs, err := p.api.ListRecords(ctx, z.id)
		if err != nil {
			return nil, fmt.Errorf("records of %s: %w", z.name, err)
		}
		out = append(out, p.endpointsOf(z, recs)...)
	}
	return out, nil
}

type setKey struct{ name, typ string }

// endpointsOf groups the records of a zone into endpoints.
func (p *Provider) endpointsOf(z zone, recs []domaincrush.Record) []*webhook.Endpoint {
	sets := map[setKey]*webhook.Endpoint{}
	var order []setKey
	for _, r := range recs {
		typ := strings.ToUpper(r.Type)
		if !Supported[typ] {
			continue
		}
		name := absName(r.Name, z)
		if !p.allowed(name) {
			continue
		}
		k := setKey{name, typ}
		ep, ok := sets[k]
		if !ok {
			ep = &webhook.Endpoint{DNSName: name, RecordType: typ, RecordTTL: int64(r.TTL)}
			sets[k] = ep
			order = append(order, k)
		}
		ep.Targets = append(ep.Targets, targetOf(typ, r))
	}
	out := make([]*webhook.Endpoint, 0, len(order))
	for _, k := range order {
		ep := sets[k]
		sort.Strings(ep.Targets)
		out = append(out, ep)
	}
	return out
}

// targetOf renders a record value the way external-dns writes targets.
func targetOf(typ string, r domaincrush.Record) string {
	v := strings.TrimSpace(r.Value)
	prio := 0
	if r.Priority != nil {
		prio = *r.Priority
	}
	switch typ {
	case "CNAME", "NS":
		return strings.TrimSuffix(v, ".")
	case "TXT":
		return unquote(v)
	case "MX":
		if r.Priority == nil {
			prio = 10
		}
		return strconv.Itoa(prio) + " " + strings.TrimSuffix(v, ".")
	case "SRV":
		return strconv.Itoa(prio) + " " + strings.TrimSuffix(v, ".")
	}
	return v
}

// unquote drops one pair of surrounding double quotes. external-dns quotes
// its ownership TXT records; domaincrush stores TXT data without quotes (they
// would otherwise become part of the published text).
func unquote(v string) string {
	if len(v) >= 2 && strings.HasPrefix(v, `"`) && strings.HasSuffix(v, `"`) {
		return v[1 : len(v)-1]
	}
	return v
}

// recordOf turns one target of an endpoint into a record.
func recordOf(typ, name, target string, ttl int) (domaincrush.Record, error) {
	r := domaincrush.Record{Type: typ, Name: name, TTL: ttl}
	t := strings.TrimSpace(target)
	switch typ {
	case "A", "AAAA":
		ip, err := netip.ParseAddr(t)
		if err != nil || (typ == "A") != ip.Is4() {
			return r, fmt.Errorf("%s %s: invalid address %q", typ, name, target)
		}
		r.Value = ip.String()
	case "CNAME", "NS":
		r.Value = strings.TrimSuffix(t, ".")
	case "TXT":
		r.Value = unquote(t)
	case "MX":
		f := strings.Fields(t)
		if len(f) != 2 {
			return r, fmt.Errorf("MX %s: target %q is not \"<preference> <host>\"", name, target)
		}
		prio, err := strconv.Atoi(f[0])
		if err != nil || prio < 0 || prio > 65535 {
			return r, fmt.Errorf("MX %s: invalid preference in %q", name, target)
		}
		r.Priority, r.Value = &prio, strings.TrimSuffix(f[1], ".")
	case "SRV":
		f := strings.Fields(t)
		if len(f) != 4 {
			return r, fmt.Errorf("SRV %s: target %q is not \"<priority> <weight> <port> <target>\"", name, target)
		}
		prio, err := strconv.Atoi(f[0])
		if err != nil || prio < 0 || prio > 65535 {
			return r, fmt.Errorf("SRV %s: invalid priority in %q", name, target)
		}
		f[3] = strings.TrimSuffix(f[3], ".")
		r.Priority, r.Value = &prio, strings.Join(f[1:], " ")
	default:
		return r, fmt.Errorf("record type %s is not supported by domaincrush", typ)
	}
	return r, nil
}

// targetKey makes targets comparable: host names and addresses are case
// insensitive, TXT data is not.
func targetKey(typ, target string) string {
	t := strings.TrimSpace(target)
	switch typ {
	case "TXT":
		return unquote(t)
	case "A", "AAAA":
		if ip, err := netip.ParseAddr(t); err == nil {
			return ip.String()
		}
	}
	return strings.Join(strings.Fields(strings.TrimSuffix(strings.ToLower(t), ".")), " ")
}

// AdjustEndpoints normalises the desired endpoints so that they compare equal
// to what Records returns: default TTL, no quotes around TXT data, no
// trailing dots. Unsupported record types are dropped with a warning.
func (p *Provider) AdjustEndpoints(eps []*webhook.Endpoint) ([]*webhook.Endpoint, error) {
	out := make([]*webhook.Endpoint, 0, len(eps))
	for _, ep := range eps {
		if ep == nil {
			continue
		}
		typ := strings.ToUpper(ep.RecordType)
		if !Supported[typ] {
			p.log.Warn("record type not supported by domaincrush, ignoring", "name", ep.DNSName, "type", ep.RecordType)
			continue
		}
		ep.RecordType = typ
		if ep.RecordTTL <= 0 {
			ep.RecordTTL = p.cfg.DefaultTTL
		}
		for i, t := range ep.Targets {
			switch typ {
			case "TXT":
				ep.Targets[i] = unquote(strings.TrimSpace(t))
			case "CNAME", "NS", "MX", "SRV":
				ep.Targets[i] = strings.TrimSuffix(strings.TrimSpace(t), ".")
			}
		}
		out = append(out, ep)
	}
	return out, nil
}

// zoneChange collects the work for one zone.
type zoneChange struct {
	zone    zone
	deletes []*webhook.Endpoint
	updates []*webhook.Endpoint
	creates []*webhook.Endpoint
}

// ApplyChanges applies a change set. All endpoints are validated before the
// first write, so an invalid change set changes nothing.
func (p *Provider) ApplyChanges(ctx context.Context, ch *webhook.Changes) error {
	p.apply.Lock()
	defer p.apply.Unlock()

	if ch == nil || len(ch.Create)+len(ch.UpdateNew)+len(ch.Delete) == 0 {
		return nil
	}
	zones, err := p.zoneList(ctx, false)
	if err != nil {
		return err
	}
	byZone := map[string]*zoneChange{}
	var order []string
	refreshed := false
	add := func(ep *webhook.Endpoint, kind string) error {
		if ep == nil {
			return nil
		}
		name := normName(ep.DNSName)
		typ := strings.ToUpper(ep.RecordType)
		if !Supported[typ] {
			return fmt.Errorf("%s %s: record type not supported by domaincrush", typ, name)
		}
		hint := ""
		if typ == "TXT" {
			hint = " (with the default naming, the ownership TXT record of a zone apex ends up outside the zone; " +
				"run external-dns with --txt-prefix=extdns-%{record_type}.)"
		}
		if !p.allowed(name) {
			return fmt.Errorf("%s %s: outside the domain filter%s", typ, name, hint)
		}
		z, ok := zoneFor(zones, name)
		if !ok && !refreshed {
			// A domain bought after the last refresh.
			refreshed = true
			if zones, err = p.zoneList(ctx, true); err != nil {
				return err
			}
			z, ok = zoneFor(zones, name)
		}
		if !ok {
			return fmt.Errorf("%s %s: not inside an active domain of this account%s", typ, name, hint)
		}
		// Validate every target now, before anything is written.
		for _, t := range ep.Targets {
			if _, err := recordOf(typ, relName(name, z), t, 0); err != nil {
				return err
			}
		}
		zc := byZone[z.id]
		if zc == nil {
			zc = &zoneChange{zone: z}
			byZone[z.id] = zc
			order = append(order, z.id)
		}
		e := *ep
		e.DNSName, e.RecordType = name, typ
		switch kind {
		case "delete":
			zc.deletes = append(zc.deletes, &e)
		case "update":
			zc.updates = append(zc.updates, &e)
		default:
			zc.creates = append(zc.creates, &e)
		}
		return nil
	}
	for _, ep := range ch.Delete {
		if err := add(ep, "delete"); err != nil {
			return err
		}
	}
	for _, ep := range ch.UpdateNew {
		if err := add(ep, "update"); err != nil {
			return err
		}
	}
	for _, ep := range ch.Create {
		if err := add(ep, "create"); err != nil {
			return err
		}
	}
	for _, id := range order {
		if err := p.applyZone(ctx, byZone[id]); err != nil {
			return err
		}
	}
	return nil
}

// applyZone applies the changes of one zone against its current records:
// deletes first (frees names for CNAMEs), then updates, then creates. Every
// step is idempotent, so a retried change set does not duplicate records.
func (p *Provider) applyZone(ctx context.Context, zc *zoneChange) error {
	z := zc.zone
	recs, err := p.api.ListRecords(ctx, z.id)
	if err != nil {
		return fmt.Errorf("records of %s: %w", z.name, err)
	}
	// current: record set -> target key -> records
	current := map[setKey]map[string][]domaincrush.Record{}
	for _, r := range recs {
		typ := strings.ToUpper(r.Type)
		k := setKey{absName(r.Name, z), typ}
		if current[k] == nil {
			current[k] = map[string][]domaincrush.Record{}
		}
		tk := targetKey(typ, targetOf(typ, r))
		current[k][tk] = append(current[k][tk], r)
	}

	for _, ep := range zc.deletes {
		k := setKey{ep.DNSName, ep.RecordType}
		for _, t := range ep.Targets {
			tk := targetKey(ep.RecordType, t)
			for _, r := range current[k][tk] {
				if err := p.del(ctx, z, ep, r); err != nil {
					return err
				}
			}
			delete(current[k], tk)
		}
	}

	for _, ep := range zc.updates {
		k := setKey{ep.DNSName, ep.RecordType}
		ttl := p.ttl(ep)
		want := map[string]string{}
		for _, t := range ep.Targets {
			want[targetKey(ep.RecordType, t)] = t
		}
		for tk, rs := range current[k] {
			if _, keep := want[tk]; !keep {
				for _, r := range rs {
					if err := p.del(ctx, z, ep, r); err != nil {
						return err
					}
				}
				delete(current[k], tk)
				continue
			}
			// Keep one record per target; drop duplicates, fix the TTL.
			for i, r := range rs {
				if i > 0 {
					if err := p.del(ctx, z, ep, r); err != nil {
						return err
					}
					continue
				}
				if r.TTL != ttl {
					upd := r
					upd.TTL = ttl
					if err := p.update(ctx, z, ep, upd); err != nil {
						return err
					}
				}
			}
			current[k][tk] = rs[:1]
		}
		for _, tk := range sortedKeys(want) {
			if len(current[k][tk]) > 0 {
				continue
			}
			if err := p.create(ctx, z, ep, want[tk], ttl); err != nil {
				return err
			}
		}
	}

	for _, ep := range zc.creates {
		k := setKey{ep.DNSName, ep.RecordType}
		ttl := p.ttl(ep)
		for _, t := range ep.Targets {
			if len(current[k][targetKey(ep.RecordType, t)]) > 0 {
				p.log.Debug("record exists, skipping create", "name", ep.DNSName, "type", ep.RecordType, "target", t)
				continue
			}
			if err := p.create(ctx, z, ep, t, ttl); err != nil {
				return err
			}
			if current[k] == nil {
				current[k] = map[string][]domaincrush.Record{}
			}
			current[k][targetKey(ep.RecordType, t)] = []domaincrush.Record{{}}
		}
	}
	return nil
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (p *Provider) ttl(ep *webhook.Endpoint) int {
	if ep.RecordTTL > 0 {
		return int(ep.RecordTTL)
	}
	return int(p.cfg.DefaultTTL)
}

func (p *Provider) create(ctx context.Context, z zone, ep *webhook.Endpoint, target string, ttl int) error {
	r, err := recordOf(ep.RecordType, relName(ep.DNSName, z), target, ttl)
	if err != nil {
		return err
	}
	p.log.Info("create record", "zone", z.name, "name", ep.DNSName, "type", ep.RecordType, "target", target, "ttl", ttl, "dryRun", p.cfg.DryRun)
	if p.cfg.DryRun {
		return nil
	}
	if _, err := p.api.CreateRecord(ctx, z.id, r); err != nil {
		return fmt.Errorf("create %s %s %q: %w", ep.RecordType, ep.DNSName, target, err)
	}
	return nil
}

func (p *Provider) update(ctx context.Context, z zone, ep *webhook.Endpoint, r domaincrush.Record) error {
	p.log.Info("update record", "zone", z.name, "name", ep.DNSName, "type", ep.RecordType, "value", r.Value, "ttl", r.TTL, "dryRun", p.cfg.DryRun)
	if p.cfg.DryRun {
		return nil
	}
	if err := p.api.UpdateRecord(ctx, z.id, r); err != nil && !domaincrush.IsNotFound(err) {
		return fmt.Errorf("update %s %s: %w", ep.RecordType, ep.DNSName, err)
	}
	return nil
}

func (p *Provider) del(ctx context.Context, z zone, ep *webhook.Endpoint, r domaincrush.Record) error {
	p.log.Info("delete record", "zone", z.name, "name", ep.DNSName, "type", ep.RecordType, "value", r.Value, "dryRun", p.cfg.DryRun)
	if p.cfg.DryRun {
		return nil
	}
	if err := p.api.DeleteRecord(ctx, z.id, r.ID); err != nil && !domaincrush.IsNotFound(err) {
		return fmt.Errorf("delete %s %s: %w", ep.RecordType, ep.DNSName, err)
	}
	return nil
}

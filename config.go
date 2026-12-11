package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Route maps a public path prefix to an internal backend service (under one HTTPSite).
type Route struct {
	Prefix        string `json:"prefix"`         // public prefix, e.g. "serviceA" (no leading slash); "/" = domain root (catch-all)
	Target        string `json:"target"`         // backend address, e.g. "http://10.8.0.5:8080"
	StripPrefix   bool   `json:"strip_prefix"`   // whether to strip /prefix when forwarding
	Description   string `json:"description"`    // notes
	Enabled       bool   `json:"enabled"`        // whether the route is active
	MaxConcurrent int    `json:"max_concurrent"` // max simultaneous forwarded requests (0 = unlimited)
}

// HTTPSite is one public hostname served as an HTTP reverse proxy, with a set of
// path-prefix routes under it. inproxy terminates TLS (automatic Let's Encrypt
// cert for Host) and reverse-proxies each prefix to its backend.
type HTTPSite struct {
	Host        string  `json:"host"`        // public FQDN, e.g. "tools.aperture-x.com"
	Description string  `json:"description"` // notes
	Routes      []Route `json:"routes"`      // path-prefix routes under this host
}

// Forward is a raw L4 port forward: a public listen port whose connections are
// piped to an internal host:port. Carries any TCP protocol (SSH, RDP, databases)
// or UDP datagrams (DNS, WireGuard, syslog, ...) depending on Proto.
type Forward struct {
	Name        string `json:"name"`        // unique identifier
	Proto       string `json:"proto"`       // "tcp" | "udp" | "tcp+udp" (empty = tcp, legacy)
	Listen      string `json:"listen"`      // external listen addr, e.g. ":2222" or "0.0.0.0:2222"
	Target      string `json:"target"`      // internal host:port, e.g. "10.8.0.5:22"
	ProxyProto  bool   `json:"proxy_proto"` // prepend a PROXY protocol v2 header (TCP only) so the backend learns the real client IP
	Description string `json:"description"` // notes
	Enabled     bool   `json:"enabled"`     // whether the forward is active
}

// DNATRule is a kernel destination-NAT mapping: connections arriving on a public
// port are rewritten (in iptables' nat table) to an internal host:port. Unlike
// Forward (a userspace TCP relay) this happens in the kernel, supports UDP, and
// can preserve the client's source IP (when SNAT is off).
type DNATRule struct {
	Name        string `json:"name"`        // unique identifier
	Proto       string `json:"proto"`       // "tcp" | "udp"
	ListenPort  int    `json:"listen_port"` // public port to match
	Target      string `json:"target"`      // internal host:port, e.g. "10.8.0.60:8765"
	SNAT        bool   `json:"snat"`        // masquerade return path (needed when the target won't route replies back through this host)
	Description string `json:"description"` // notes
	Enabled     bool   `json:"enabled"`     // whether the rule is active
}

// PortForward is one public-port mapping under a Domain. When ManageCert is true,
// inproxy terminates TLS on Port with an automatic Let's Encrypt certificate and
// reverse-proxies to the backend; when false, inproxy passes the TLS connection
// through to the backend untouched (the backend presents its own certificate).
type PortForward struct {
	Port        int    `json:"port"`        // public port, e.g. 443
	Target      string `json:"target"`      // internal "ip:port", e.g. "10.8.0.60:18443"
	ManageCert  bool   `json:"manage_cert"` // true: terminate + Let's Encrypt; false: TLS passthrough
	BackendTLS  bool   `json:"backend_tls"` // terminate mode: backend speaks https (else http)
	SkipVerify  bool   `json:"skip_verify"` // terminate + backend_tls: skip backend cert verification
	ProxyProto  bool   `json:"proxy_proto"` // passthrough: prepend a PROXY protocol v2 header so the backend learns the real client IP
	Description string `json:"description"` // notes
	Enabled     bool   `json:"enabled"`     // whether this mapping is active
}

// Domain is one public hostname (matched by TLS SNI) with a set of per-port
// forwards under it.
type Domain struct {
	Host        string        `json:"host"`        // public FQDN, e.g. "aperturemail.aperture-x.com"
	Description string        `json:"description"` // notes
	Forwards    []PortForward `json:"forwards"`    // one per public port
}

// compiledPF is a runtime port-forward: the rule plus, for terminate mode, a
// prebuilt reverse proxy.
type compiledPF struct {
	Host string
	PortForward
	proxy *httputil.ReverseProxy // non-nil only in terminate (ManageCert) mode
}

// configFile is the on-disk shape. The first release stored a bare JSON array of
// routes; loadConfig still accepts that and migrates it into this object.
type configFile struct {
	Sites    []HTTPSite `json:"sites"`
	Forwards []Forward  `json:"forwards"`
	DNAT     []DNATRule `json:"dnat"`
	Domains  []Domain   `json:"domains"`
}

// compiledRoute is a runtime route with its prebuilt reverse proxy.
type compiledRoute struct {
	Route
	proxy   *httputil.ReverseProxy
	limiter chan struct{} // semaphore capping in-flight requests; nil means unlimited
}

// prefixPattern restricts a prefix to safe URL path characters.
var prefixPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

// rootPrefix is the Route.Prefix value of a domain's root mapping: it matches
// every path under the host that no named prefix claims.
const rootPrefix = "/"

// IsRoot reports whether r is the domain's root ("/") mapping.
func (r Route) IsRoot() bool { return r.Prefix == rootPrefix }

// reserved prefixes may not be claimed by business routes (admin / health).
var reserved = map[string]bool{"_admin": true, "_healthz": true}

// Store holds all routes in a thread-safe way and persists them to a JSON file.
type Store struct {
	mu            sync.RWMutex
	path          string
	sites         []HTTPSite
	forwards      []Forward
	dnat          []DNATRule
	domains       []Domain
	compiledSites map[string][]compiledRoute     // lower-host -> routes, longest prefix first
	compiledDom   map[int]map[string]*compiledPF // port -> lower-cased host -> rule
	onForward     func(forwards []Forward)       // notified after forwards change (set by main)
	onDNAT        func(rules []DNATRule)         // notified after DNAT rules change (set by main)
	onDomain      func()                         // notified after domains change (set by main)
}

// NewStore loads the config from disk (creating an empty one if missing).
// defaultHost is the hostname legacy flat path-routes are migrated under (the
// main EXTERNAL_HOST, e.g. tools.aperture-x.com).
func NewStore(path, defaultHost string) (*Store, error) {
	s := &Store{path: path}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create config dir: %w", err)
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		s.sites, s.forwards, s.dnat, s.domains = []HTTPSite{}, []Forward{}, []DNATRule{}, []Domain{}
		if err := s.persistLocked(); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	} else if len(data) > 0 {
		sites, forwards, dnat, domains, err := parseConfig(data, defaultHost)
		if err != nil {
			return nil, fmt.Errorf("parse config %s: %w", path, err)
		}
		s.sites, s.forwards, s.dnat, s.domains = sites, forwards, dnat, domains
	}
	if err := s.recompileLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

// migrateRoutes wraps legacy flat path-routes into a single HTTPSite under host.
func migrateRoutes(routes []Route, host string) []HTTPSite {
	if len(routes) == 0 || host == "" {
		return []HTTPSite{}
	}
	return []HTTPSite{{Host: host, Routes: routes}}
}

// parseConfig accepts the object form, the original bare-array-of-routes form,
// and the intermediate form that had a flat "vhosts" list (migrated into the
// nested "domains" model: each old vhost becomes a domain with one 443 forward).
func parseConfig(data []byte, defaultHost string) ([]HTTPSite, []Forward, []DNATRule, []Domain, error) {
	trimmed := strings.TrimSpace(string(data))
	if strings.HasPrefix(trimmed, "[") { // legacy: bare array of routes
		var routes []Route
		if err := json.Unmarshal(data, &routes); err != nil {
			return nil, nil, nil, nil, err
		}
		return migrateRoutes(routes, defaultHost), []Forward{}, []DNATRule{}, []Domain{}, nil
	}
	var cf struct {
		Sites    []HTTPSite `json:"sites"`
		Routes   []Route    `json:"routes"` // legacy flat path-routes (pre-multi-domain)
		Forwards []Forward  `json:"forwards"`
		DNAT     []DNATRule `json:"dnat"`
		Domains  []Domain   `json:"domains"`
		VHosts   []struct {
			Host        string `json:"host"`
			Target      string `json:"target"`
			SkipVerify  bool   `json:"skip_verify"`
			Description string `json:"description"`
			Enabled     bool   `json:"enabled"`
		} `json:"vhosts"`
	}
	if err := json.Unmarshal(data, &cf); err != nil {
		return nil, nil, nil, nil, err
	}
	sites := cf.Sites
	if sites == nil {
		sites = []HTTPSite{}
	}
	if len(sites) == 0 && len(cf.Routes) > 0 { // migrate legacy flat routes -> one site
		sites = migrateRoutes(cf.Routes, defaultHost)
	}
	domains := cf.Domains
	if domains == nil {
		domains = []Domain{}
	}
	for _, v := range cf.VHosts { // migrate legacy flat vhosts -> nested domains
		host := v.Target
		https := false
		if u, err := url.Parse(v.Target); err == nil && u.Host != "" {
			host = u.Host
			https = u.Scheme == "https"
		}
		domains = append(domains, Domain{
			Host:        v.Host,
			Description: v.Description,
			Forwards: []PortForward{{
				Port: 443, Target: host, ManageCert: true,
				BackendTLS: https, SkipVerify: v.SkipVerify, Enabled: v.Enabled,
			}},
		})
	}
	if cf.Forwards == nil {
		cf.Forwards = []Forward{}
	}
	if cf.DNAT == nil {
		cf.DNAT = []DNATRule{}
	}
	return sites, cf.Forwards, cf.DNAT, domains, nil
}

// SetDNATListener registers a callback invoked (outside the lock) whenever the
// set of DNAT rules changes, so the runtime manager can reconcile iptables.
func (s *Store) SetDNATListener(fn func([]DNATRule)) {
	s.mu.Lock()
	s.onDNAT = fn
	s.mu.Unlock()
}

// SetDomainListener registers a callback invoked (outside the lock) whenever the
// set of domains changes, so the runtime router can reconcile its listeners.
func (s *Store) SetDomainListener(fn func()) {
	s.mu.Lock()
	s.onDomain = fn
	s.mu.Unlock()
}

// SetForwardListener registers a callback invoked (outside the lock) whenever the
// set of forwards changes, so the runtime forwarder can reconcile its listeners.
func (s *Store) SetForwardListener(fn func([]Forward)) {
	s.mu.Lock()
	s.onForward = fn
	s.mu.Unlock()
}

// ListSites returns a copy of the configured HTTP sites.
func (s *Store) ListSites() []HTTPSite {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]HTTPSite, len(s.sites))
	copy(out, s.sites)
	return out
}

// MatchSite returns the enabled route under host with the longest matching
// prefix (case-insensitive host). The root ("/") route, if any, is sorted last
// and catches every path no named prefix claims.
func (s *Store) MatchSite(host, path string) (*compiledRoute, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	routes := s.compiledSites[strings.ToLower(host)]
	for i := range routes {
		c := &routes[i]
		if c.IsRoot() {
			return c, true
		}
		p := "/" + c.Prefix
		if path == p || strings.HasPrefix(path, p+"/") {
			return c, true
		}
	}
	return nil, false
}

// IsHTTPHost reports whether host is a configured HTTP site (so the ACME host
// policy obtains a certificate for it — these sites are always TLS-terminated).
func (s *Store) IsHTTPHost(host string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.compiledSites[strings.ToLower(host)]
	return ok
}

// UpsertSite adds or updates an HTTP site and all its routes (unique by host).
// Empty oldHost = add.
// eqExact compares keys case-sensitively (forward/DNAT names).
func eqExact(a, b string) bool { return a == b }

// upsertByKey adds (oldKey=="") or updates item in list, keyed by keyOf and
// compared with eq. kind is used in error messages. Returns the updated list.
func upsertByKey[T any](list []T, oldKey string, item T, keyOf func(T) string, eq func(a, b string) bool, kind string) ([]T, error) {
	find := func(k string) int {
		for i := range list {
			if eq(keyOf(list[i]), k) {
				return i
			}
		}
		return -1
	}
	newKey := keyOf(item)
	if oldKey == "" { // add
		if find(newKey) >= 0 {
			return nil, fmt.Errorf("%s %q already exists", kind, newKey)
		}
		return append(list, item), nil
	}
	if !eq(oldKey, newKey) && find(newKey) >= 0 { // renamed onto an existing key
		return nil, fmt.Errorf("%s %q already exists", kind, newKey)
	}
	if i := find(oldKey); i >= 0 {
		list[i] = item
		return list, nil
	}
	return nil, fmt.Errorf("%s %q to update does not exist", kind, oldKey)
}

// deleteByKey removes the item with key k from list.
func deleteByKey[T any](list []T, k string, keyOf func(T) string, eq func(a, b string) bool, kind string) ([]T, error) {
	out := list[:0]
	removed := false
	for _, e := range list {
		if eq(keyOf(e), k) {
			removed = true
			continue
		}
		out = append(out, e)
	}
	if !removed {
		return nil, fmt.Errorf("%s %q does not exist", kind, k)
	}
	return out, nil
}

func siteHost(s HTTPSite) string { return s.Host }
func fwdName(f Forward) string   { return f.Name }
func dnatName(d DNATRule) string { return d.Name }
func domainHost(d Domain) string { return d.Host }

func (s *Store) UpsertSite(oldHost string, site HTTPSite) error {
	if err := validateSite(&site); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := upsertByKey(s.sites, oldHost, site, siteHost, strings.EqualFold, "site")
	if err != nil {
		return err
	}
	s.sites = list
	return s.commitLocked()
}

// DeleteSite removes an HTTP site (and all its routes) by host.
func (s *Store) DeleteSite(host string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := deleteByKey(s.sites, host, siteHost, strings.EqualFold, "site")
	if err != nil {
		return err
	}
	s.sites = list
	return s.commitLocked()
}

// validateSite checks and normalizes an HTTP site and its routes in place.
func validateSite(site *HTTPSite) error {
	site.Host = strings.TrimSpace(strings.ToLower(site.Host))
	if !hostPattern.MatchString(site.Host) {
		return errors.New("host must be a valid domain name, e.g. tools.example.com")
	}
	site.Description = strings.TrimSpace(site.Description)
	seen := map[string]bool{}
	for i := range site.Routes {
		r := &site.Routes[i]
		raw := strings.TrimSpace(r.Prefix)
		r.Prefix = strings.Trim(raw, "/")
		if r.Prefix == "" && raw != "" { // "/" (only slashes) = domain root
			r.Prefix = rootPrefix
		}
		r.Target = strings.TrimSpace(r.Target)
		r.Description = strings.TrimSpace(r.Description)
		if err := validate(*r); err != nil {
			return err
		}
		if seen[r.Prefix] {
			return fmt.Errorf("duplicate path prefix %q for this domain", r.Prefix)
		}
		seen[r.Prefix] = true
	}
	return nil
}

func validate(r Route) error {
	if r.Prefix == "" {
		return errors.New("path prefix is required (use / to map the domain root)")
	}
	if !r.IsRoot() && !prefixPattern.MatchString(r.Prefix) {
		return errors.New("prefix must be / (domain root), or contain only letters, digits, underscore and hyphen and start with a letter or digit")
	}
	if reserved[r.Prefix] {
		return fmt.Errorf("prefix %q is reserved and cannot be used", r.Prefix)
	}
	u, err := url.Parse(r.Target)
	if err != nil {
		return fmt.Errorf("invalid backend address: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("backend address must start with http:// or https://")
	}
	if u.Host == "" {
		return errors.New("backend address is missing host/port")
	}
	if r.MaxConcurrent < 0 {
		return errors.New("max concurrency must be a non-negative integer (0 = unlimited)")
	}
	return nil
}

// commitLocked recompiles and persists; the caller must hold the write lock.
func (s *Store) commitLocked() error {
	if err := s.recompileLocked(); err != nil {
		return err
	}
	return s.persistLocked()
}

func (s *Store) recompileLocked() error {
	sites := make(map[string][]compiledRoute)
	for _, st := range s.sites {
		var crs []compiledRoute
		for _, r := range st.Routes {
			if !r.Enabled {
				continue
			}
			p, err := buildProxy(r)
			if err != nil {
				return fmt.Errorf("site %q route %q: %w", st.Host, r.Prefix, err)
			}
			cr := compiledRoute{Route: r, proxy: p}
			if r.MaxConcurrent > 0 {
				cr.limiter = make(chan struct{}, r.MaxConcurrent)
			}
			crs = append(crs, cr)
		}
		// longest prefix first, so /a does not steal requests meant for /ab;
		// the root ("/") catch-all always goes last
		sort.SliceStable(crs, func(i, j int) bool {
			if crs[i].IsRoot() != crs[j].IsRoot() {
				return crs[j].IsRoot()
			}
			return len(crs[i].Prefix) > len(crs[j].Prefix)
		})
		sites[strings.ToLower(st.Host)] = crs // entry exists even with no routes (still needs a cert)
	}
	s.compiledSites = sites

	dom := make(map[int]map[string]*compiledPF)
	for _, d := range s.domains {
		for _, f := range d.Forwards {
			if !f.Enabled {
				continue
			}
			cp := &compiledPF{Host: d.Host, PortForward: f}
			switch {
			case f.Port == 80:
				// :80 is plaintext HTTP — always a reverse proxy to the backend (http)
				p, err := buildTerminateProxy(d.Host, PortForward{Target: f.Target})
				if err != nil {
					return fmt.Errorf("domain %q port 80: %w", d.Host, err)
				}
				cp.proxy = p
			case f.ManageCert:
				p, err := buildTerminateProxy(d.Host, f)
				if err != nil {
					return fmt.Errorf("domain %q port %d: %w", d.Host, f.Port, err)
				}
				cp.proxy = p
			}
			if dom[f.Port] == nil {
				dom[f.Port] = make(map[string]*compiledPF)
			}
			dom[f.Port][strings.ToLower(d.Host)] = cp
		}
	}
	s.compiledDom = dom
	return nil
}

// MatchDomain returns the enabled forward for (host, port), case-insensitive.
func (s *Store) MatchDomain(host string, port int) (*compiledPF, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m := s.compiledDom[port]
	if m == nil {
		return nil, false
	}
	cp, ok := m[strings.ToLower(host)]
	return cp, ok
}

// IsTerminateHost reports whether host has an enabled terminate (manage-cert)
// forward on any port. Used by the ACME host policy to decide which names to
// obtain certificates for (passthrough hosts are excluded — the backend owns them).
func (s *Store) IsTerminateHost(host string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	h := strings.ToLower(host)
	for _, m := range s.compiledDom {
		if cp, ok := m[h]; ok && cp.ManageCert {
			return true
		}
	}
	return false
}

// DomainPorts returns every distinct enabled public port. The caller skips the
// main proxy port (which already has a listener) and opens the rest.
func (s *Store) DomainPorts() []int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var ports []int
	for p := range s.compiledDom {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports
}

func (s *Store) persistLocked() error {
	sites, forwards, dnat, domains := s.sites, s.forwards, s.dnat, s.domains
	if sites == nil {
		sites = []HTTPSite{}
	}
	if forwards == nil {
		forwards = []Forward{}
	}
	if dnat == nil {
		dnat = []DNATRule{}
	}
	if domains == nil {
		domains = []Domain{}
	}
	data, err := json.MarshalIndent(configFile{Sites: sites, Forwards: forwards, DNAT: dnat, Domains: domains}, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	return os.Rename(tmp, s.path) // atomic replace
}

// ---------- Forwards (TCP port forwarding) ----------

// ListForwards returns a copy of the configured forwards.
func (s *Store) ListForwards() []Forward {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Forward, len(s.forwards))
	copy(out, s.forwards)
	return out
}

// UpsertForward adds or updates a forward (unique by name). Empty oldName = add.
func (s *Store) UpsertForward(oldName string, f Forward) error {
	if err := validateForward(&f); err != nil {
		return err
	}
	s.mu.Lock()
	// no two forwards may bind the same proto + listen address
	for _, e := range s.forwards {
		if e.Name != f.Name && e.Proto == f.Proto && e.Listen == f.Listen {
			s.mu.Unlock()
			return fmt.Errorf("%s listen address %q is already used by forward %q", f.Proto, f.Listen, e.Name)
		}
	}
	list, err := upsertByKey(s.forwards, oldName, f, fwdName, eqExact, "forward")
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.forwards = list
	if err := s.persistLocked(); err != nil {
		s.mu.Unlock()
		return err
	}
	s.mu.Unlock()
	s.fireForwards()
	return nil
}

// DeleteForward removes a forward by name.
func (s *Store) DeleteForward(name string) error {
	s.mu.Lock()
	list, err := deleteByKey(s.forwards, name, fwdName, eqExact, "forward")
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.forwards = list
	if err := s.persistLocked(); err != nil {
		s.mu.Unlock()
		return err
	}
	s.mu.Unlock()
	s.fireForwards()
	return nil
}

// fireForwards notifies the registered listener with a snapshot of the forwards.
func (s *Store) fireForwards() {
	s.mu.RLock()
	fn := s.onForward
	snap := make([]Forward, len(s.forwards))
	copy(snap, s.forwards)
	s.mu.RUnlock()
	if fn != nil {
		fn(snap)
	}
}

// ---------- DNAT rules (kernel destination NAT) ----------

// ListDNAT returns a copy of the configured DNAT rules.
func (s *Store) ListDNAT() []DNATRule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]DNATRule, len(s.dnat))
	copy(out, s.dnat)
	return out
}

// UpsertDNAT adds or updates a DNAT rule (unique by name). Empty oldName = add.
func (s *Store) UpsertDNAT(oldName string, d DNATRule) error {
	if err := validateDNAT(&d); err != nil {
		return err
	}
	s.mu.Lock()
	// no two rules may claim the same proto + public port
	for _, e := range s.dnat {
		if e.Name != d.Name && e.Proto == d.Proto && e.ListenPort == d.ListenPort {
			s.mu.Unlock()
			return fmt.Errorf("%s port %d is already used by rule %q", d.Proto, d.ListenPort, e.Name)
		}
	}
	list, err := upsertByKey(s.dnat, oldName, d, dnatName, eqExact, "rule")
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.dnat = list
	if err := s.persistLocked(); err != nil {
		s.mu.Unlock()
		return err
	}
	s.mu.Unlock()
	s.fireDNAT()
	return nil
}

// DeleteDNAT removes a DNAT rule by name.
func (s *Store) DeleteDNAT(name string) error {
	s.mu.Lock()
	list, err := deleteByKey(s.dnat, name, dnatName, eqExact, "rule")
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.dnat = list
	if err := s.persistLocked(); err != nil {
		s.mu.Unlock()
		return err
	}
	s.mu.Unlock()
	s.fireDNAT()
	return nil
}

func (s *Store) fireDNAT() {
	s.mu.RLock()
	fn := s.onDNAT
	snap := make([]DNATRule, len(s.dnat))
	copy(snap, s.dnat)
	s.mu.RUnlock()
	if fn != nil {
		fn(snap)
	}
}

// validateDNAT checks and normalizes a DNAT rule in place.
func validateDNAT(d *DNATRule) error {
	d.Name = strings.TrimSpace(d.Name)
	if !prefixPattern.MatchString(d.Name) {
		return errors.New("name may contain only letters, digits, underscore and hyphen, and must start with a letter or digit")
	}
	d.Proto = strings.ToLower(strings.TrimSpace(d.Proto))
	if d.Proto != "tcp" && d.Proto != "udp" {
		return errors.New("protocol must be tcp or udp")
	}
	if d.ListenPort < 1 || d.ListenPort > 65535 {
		return errors.New("public port must be between 1 and 65535")
	}
	target, err := normalizeHostPort(strings.TrimSpace(d.Target), false)
	if err != nil {
		return fmt.Errorf("internal target: %w", err)
	}
	d.Target = target
	d.Description = strings.TrimSpace(d.Description)
	return nil
}

// ---------- Domains (SNI-routed, per-port terminate or passthrough) ----------

// hostPattern matches a plausible FQDN (at least one dot).
var hostPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$`)

// ListDomains returns a copy of the configured domains.
func (s *Store) ListDomains() []Domain {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Domain, len(s.domains))
	copy(out, s.domains)
	return out
}

// UpsertDomain adds or updates a domain and all its forwards (unique by host).
// Empty oldHost = add.
func (s *Store) UpsertDomain(oldHost string, d Domain) error {
	if err := validateDomain(&d); err != nil {
		return err
	}
	s.mu.Lock()
	list, err := upsertByKey(s.domains, oldHost, d, domainHost, strings.EqualFold, "domain")
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.domains = list
	if err := s.commitLocked(); err != nil {
		s.mu.Unlock()
		return err
	}
	s.mu.Unlock()
	s.fireDomain()
	return nil
}

// DeleteDomain removes a domain (and all its forwards) by host.
func (s *Store) DeleteDomain(host string) error {
	s.mu.Lock()
	list, err := deleteByKey(s.domains, host, domainHost, strings.EqualFold, "domain")
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.domains = list
	if err := s.commitLocked(); err != nil {
		s.mu.Unlock()
		return err
	}
	s.mu.Unlock()
	s.fireDomain()
	return nil
}

func (s *Store) fireDomain() {
	s.mu.RLock()
	fn := s.onDomain
	s.mu.RUnlock()
	if fn != nil {
		fn()
	}
}

// validateDomain checks and normalizes a domain and its forwards in place.
func validateDomain(d *Domain) error {
	d.Host = strings.TrimSpace(strings.ToLower(d.Host))
	if !hostPattern.MatchString(d.Host) {
		return errors.New("host must be a valid domain name, e.g. mail.example.com")
	}
	d.Description = strings.TrimSpace(d.Description)
	if len(d.Forwards) == 0 {
		return errors.New("add at least one port forward")
	}
	seen := map[int]bool{}
	for i := range d.Forwards {
		f := &d.Forwards[i]
		f.Description = strings.TrimSpace(f.Description)
		if f.Port < 1 || f.Port > 65535 {
			return fmt.Errorf("public port must be between 1 and 65535 (got %d)", f.Port)
		}
		if f.Port == 80 {
			// :80 is always a plaintext HTTP reverse proxy; TLS settings don't apply
			f.ManageCert = false
			f.BackendTLS = false
			f.SkipVerify = false
		}
		if seen[f.Port] {
			return fmt.Errorf("duplicate public port %d for this domain", f.Port)
		}
		seen[f.Port] = true
		target, err := normalizeHostPort(strings.TrimSpace(f.Target), false)
		if err != nil {
			return fmt.Errorf("port %d target: %w", f.Port, err)
		}
		f.Target = target
		if !f.ManageCert {
			// passthrough: backend TLS settings are irrelevant
			f.BackendTLS = false
			f.SkipVerify = false
		}
	}
	return nil
}

// validateForward checks and normalizes a forward in place.
func validateForward(f *Forward) error {
	f.Name = strings.TrimSpace(f.Name)
	if !prefixPattern.MatchString(f.Name) {
		return errors.New("name may contain only letters, digits, underscore and hyphen, and must start with a letter or digit")
	}
	f.Proto = strings.ToLower(strings.TrimSpace(f.Proto))
	if f.Proto == "" {
		f.Proto = "tcp"
	}
	if f.Proto != "tcp" && f.Proto != "udp" && f.Proto != "tcp+udp" {
		return errors.New("protocol must be tcp, udp, or tcp+udp")
	}
	listen, err := normalizeListen(f.Listen)
	if err != nil {
		return err
	}
	f.Listen = listen
	target, err := normalizeHostPort(strings.TrimSpace(f.Target), false)
	if err != nil {
		return fmt.Errorf("internal target: %w", err)
	}
	f.Target = target
	f.Description = strings.TrimSpace(f.Description)
	return nil
}

// normalizeListen accepts "2222", ":2222", "0.0.0.0:2222" or "10.8.0.1:2222"
// and returns a canonical "host:port" (empty host = all interfaces).
func normalizeListen(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("external listen port is required")
	}
	if !strings.Contains(s, ":") { // bare port -> all interfaces
		s = ":" + s
	}
	return normalizeHostPort(s, true)
}

// normalizeHostPort validates a host:port. allowEmptyHost permits ":port" (bind
// all interfaces); otherwise a host is required (a forward target).
func normalizeHostPort(s string, allowEmptyHost bool) (string, error) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return "", fmt.Errorf("must be host:port (%v)", err)
	}
	if host == "" && !allowEmptyHost {
		return "", errors.New("missing host")
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return "", fmt.Errorf("invalid port %q", port)
	}
	return net.JoinHostPort(host, port), nil
}

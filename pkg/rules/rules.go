// Package rules owns the single rule store, its priority matcher, persistence
// and the Mihomo rule-provider exporter.
package rules

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"sni-gate/pkg/sniff"
)

// MatchType selects how Pattern is interpreted.
type MatchType string

const (
	MatchDomain         MatchType = "domain"
	MatchDomainWildcard MatchType = "domain_wildcard"
	MatchDomainSuffix   MatchType = "domain_suffix"
	MatchIPCIDR         MatchType = "ip_cidr"
)

// Built-in actions. The gate treats every other action as a configured exit.
const (
	ActionDeny   = "exit-deny"
	ActionDirect = "exit-direct"
)

// Rule is a single approval decision.
type Rule struct {
	ID           string    `json:"id"`
	MatchType    MatchType `json:"match_type"`
	Pattern      string    `json:"pattern"`
	Action       string    `json:"action"`
	DstPort      int       `json:"dst_port,omitempty"`
	Proto        string    `json:"proto,omitempty"`
	SrcCIDR      string    `json:"src_cidr,omitempty"`
	OverrideDest *bool     `json:"override_dest,omitempty"`
	ExpiresAt    int64     `json:"expires_at,omitempty"`
	Note         string    `json:"note,omitempty"`
	CreatedAt    int64     `json:"created_at"`
}

// Request is a sniffed flow presented to Store.Match.
type Request struct {
	SrcIP   netip.Addr
	Host    string
	DstIP   netip.Addr
	DstPort int
	Proto   string
	Now     time.Time
}

var (
	actionRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)
	idRE     = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
)

// ValidateAction reports whether an action may be used as a file/provider
// name and as a rule action.
func ValidateAction(action string) error {
	if !actionRE.MatchString(action) {
		return fmt.Errorf("action %q must match %s", action, actionRE)
	}
	return nil
}

// Normalize canonicalizes the rule in place and validates it.
func (r *Rule) Normalize(now time.Time) error {
	if err := ValidateAction(r.Action); err != nil {
		return err
	}
	switch r.MatchType {
	case MatchDomain, MatchDomainSuffix:
		host, ok := sniff.NormalizeHostname(r.Pattern)
		if !ok {
			return fmt.Errorf("pattern %q is not a valid domain", r.Pattern)
		}
		r.Pattern = host
	case MatchDomainWildcard:
		pat, err := normalizeDomainWildcard(r.Pattern)
		if err != nil {
			return err
		}
		r.Pattern = pat
	case MatchIPCIDR:
		p, err := netip.ParsePrefix(strings.TrimSpace(r.Pattern))
		if err != nil {
			return fmt.Errorf("pattern %q is not a CIDR: %w", r.Pattern, err)
		}
		r.Pattern = p.Masked().String()
	default:
		return fmt.Errorf("match_type %q must be domain, domain_wildcard, domain_suffix or ip_cidr", r.MatchType)
	}
	switch r.Proto {
	case "", "tcp", "udp":
	default:
		return fmt.Errorf("proto %q must be empty, tcp or udp", r.Proto)
	}
	if r.DstPort < 0 || r.DstPort > 65535 {
		return fmt.Errorf("dst_port %d out of range", r.DstPort)
	}
	if r.SrcCIDR != "" {
		p, err := netip.ParsePrefix(strings.TrimSpace(r.SrcCIDR))
		if err != nil {
			return fmt.Errorf("src_cidr %q is not a CIDR: %w", r.SrcCIDR, err)
		}
		r.SrcCIDR = p.Masked().String()
	}
	if r.ExpiresAt < 0 {
		return errors.New("expires_at must not be negative")
	}
	if r.ExpiresAt > 0 && r.ExpiresAt <= now.Unix() {
		return errors.New("expires_at is already in the past")
	}
	if r.CreatedAt == 0 {
		r.CreatedAt = now.Unix()
	}
	if r.ID == "" {
		id, err := NewID()
		if err != nil {
			return err
		}
		r.ID = id
	} else if !idRE.MatchString(r.ID) {
		return fmt.Errorf("id %q is invalid", r.ID)
	}
	if r.OverrideDest == nil {
		enabled := r.MatchType == MatchDomain || r.MatchType == MatchDomainWildcard || r.MatchType == MatchDomainSuffix
		r.OverrideDest = &enabled
	}
	return nil
}

// normalizeDomainWildcard canonicalizes a glob host pattern such as
// "*.tailscale.com" or "derp*.tailscale.com". Only ASCII hostname characters
// plus '*' and '?' are accepted so the pattern can never smuggle a regex,
// path separator or whitespace into the matcher.
func normalizeDomainWildcard(raw string) (string, error) {
	p := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	fail := func(why string) (string, error) {
		return "", fmt.Errorf("pattern %q is not a valid domain wildcard: %s", raw, why)
	}
	if p == "" {
		return fail("empty")
	}
	if len(p) > 253 {
		return fail("longer than 253 bytes")
	}
	if strings.HasPrefix(p, ".") {
		return fail("must not start with '.'")
	}
	if strings.Contains(p, "..") {
		return fail("must not contain '..'")
	}
	if _, err := netip.ParseAddr(p); err == nil {
		return fail("IP literals belong in ip_cidr")
	}
	hasWildcard := false
	hasDot := false
	for i := range len(p) {
		c := p[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-':
		case c == '.':
			hasDot = true
		case c == '*', c == '?':
			hasWildcard = true
		default:
			return fail(fmt.Sprintf("unsupported character %q", c))
		}
	}
	if !hasWildcard && !hasDot {
		return fail("must contain '.' or a wildcard")
	}
	return p, nil
}

// globMatch reports whether s matches pattern, where '*' matches zero or more
// bytes and '?' matches exactly one byte. It walks the input once and keeps a
// single backtrack point at the most recent '*', so the worst case is O(len(s)
// * len(pattern)) and it can never blow up exponentially or recurse.
func globMatch(pattern, s string) bool {
	pi, si := 0, 0
	star, mark := -1, 0
	for si < len(s) {
		if pi < len(pattern) {
			switch pattern[pi] {
			case '?':
				pi++
				si++
				continue
			case '*':
				star = pi
				mark = si
				pi++
				continue
			default:
				if pattern[pi] == s[si] {
					pi++
					si++
					continue
				}
			}
		}
		if star < 0 {
			return false
		}
		pi = star + 1
		mark++
		si = mark
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

// wildcardLiterals counts the non-wildcard bytes of a glob pattern. It is the
// specificity tie-breaker: derp*.tailscale.com is more specific than
// *.tailscale.com.
func wildcardLiterals(p string) int {
	n := 0
	for i := range len(p) {
		if p[i] != '*' && p[i] != '?' {
			n++
		}
	}
	return n
}

// OverridesDest reports whether an approved flow should present the sniffed
// domain to the SOCKS5 exit instead of the original IP.
func (r Rule) OverridesDest() bool {
	if r.OverrideDest == nil {
		return r.MatchType == MatchDomain || r.MatchType == MatchDomainWildcard || r.MatchType == MatchDomainSuffix
	}
	return *r.OverrideDest
}

// Expired reports whether the rule has a finite TTL that has elapsed.
func (r Rule) Expired(now time.Time) bool {
	return r.ExpiresAt > 0 && now.Unix() > r.ExpiresAt
}

// dohProtectionDomains lists the well-known DoH/DoT resolver endpoints whose
// exit-deny rules keep the router in charge of DNS resolution. Blocking them is
// the anti-bypass baseline, so "clear all rules" must never drop them.
var dohProtectionDomains = map[string]struct{}{
	"dns.alidns.com":             {},
	"doh.pub":                    {},
	"dns.pub":                    {},
	"dot.pub":                    {},
	"doh.360.cn":                 {},
	"dot.360.cn":                 {},
	"dns.quad9.net":              {},
	"dns.google":                 {},
	"dns.google.com":             {},
	"cloudflare-dns.com":         {},
	"mozilla.cloudflare-dns.com": {},
	"one.one.one.one":            {},
	"doh.dns.sb":                 {},
	"dns.sb":                     {},
	"dns.nextdns.io":             {},
	"dns.adguard.com":            {},
	"dns.adguard-dns.com":        {},
	"doh.opendns.com":            {},
	"dns.opendns.com":            {},
}

// IsDoHProtection reports whether r blocks a DoH (or DoT) resolver, which is
// exactly what the router relies on to keep LAN devices from bypassing its
// DNS. Such rules are preserved by "clear all rules".
func IsDoHProtection(r Rule) bool {
	if r.Action != ActionDeny {
		return false
	}
	if strings.Contains(strings.ToLower(r.Note), "doh") {
		return true
	}
	switch r.MatchType {
	case MatchDomain, MatchDomainSuffix, MatchDomainWildcard:
	default:
		// An IP CIDR deny cannot name a resolver by domain, and the target
		// address of a DoH endpoint is not ours to assume.
		return false
	}
	pat := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(r.Pattern)), "*.")
	if strings.HasPrefix(pat, "doh.") {
		return true
	}
	_, ok := dohProtectionDomains[pat]
	return ok
}

// NewID returns a random rule identifier.
func NewID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// Matches applies the non-priority constraints and the pattern test.
func (r Rule) Matches(req Request) bool {
	if r.Expired(req.Now) {
		return false
	}
	if r.DstPort != 0 && r.DstPort != req.DstPort {
		return false
	}
	if r.Proto != "" && r.Proto != req.Proto {
		return false
	}
	if r.SrcCIDR != "" {
		p, err := netip.ParsePrefix(r.SrcCIDR)
		if err != nil || !req.SrcIP.IsValid() || !p.Contains(req.SrcIP) {
			return false
		}
	}
	switch r.MatchType {
	case MatchDomain:
		return req.Host != "" && req.Host == r.Pattern
	case MatchDomainWildcard:
		return req.Host != "" && globMatch(r.Pattern, req.Host)
	case MatchDomainSuffix:
		return req.Host != "" && (req.Host == r.Pattern || strings.HasSuffix(req.Host, "."+r.Pattern))
	case MatchIPCIDR:
		p, err := netip.ParsePrefix(r.Pattern)
		return err == nil && req.DstIP.IsValid() && p.Contains(req.DstIP)
	}
	return false
}

// specificity orders rules of the same class: deny > exact domain >
// wildcard > longer suffix > longer CIDR prefix; ties go to the newest rule.
type class int

const (
	classNone class = iota
	classIP
	classSuffix
	classWildcard
	classDomain
	classDeny
)

func classify(r Rule) class {
	if r.Action == ActionDeny {
		return classDeny
	}
	switch r.MatchType {
	case MatchDomain:
		return classDomain
	case MatchDomainWildcard:
		return classWildcard
	case MatchDomainSuffix:
		return classSuffix
	case MatchIPCIDR:
		return classIP
	}
	return classNone
}

func (r Rule) compare(other Rule) int {
	rc, oc := classify(r), classify(other)
	if rc != oc {
		if rc > oc {
			return 1
		}
		return -1
	}
	var ra, oa int
	switch rc {
	case classWildcard:
		rl, ol := wildcardLiterals(r.Pattern), wildcardLiterals(other.Pattern)
		if rl != ol {
			ra, oa = rl, ol
			break
		}
		ra, oa = len(r.Pattern), len(other.Pattern)
	case classSuffix:
		ra, oa = len(r.Pattern), len(other.Pattern)
	case classIP:
		rp, _ := netip.ParsePrefix(r.Pattern)
		op, _ := netip.ParsePrefix(other.Pattern)
		ra, oa = rp.Bits(), op.Bits()
	}
	if ra != oa {
		if ra > oa {
			return 1
		}
		return -1
	}
	switch {
	case r.CreatedAt > other.CreatedAt:
		return 1
	case r.CreatedAt < other.CreatedAt:
		return -1
	}
	return strings.Compare(r.ID, other.ID)
}

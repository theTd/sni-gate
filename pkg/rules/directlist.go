package rules

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"strings"
)

// dnsmasq prefix directives whose payload is a list of domains terminated by a
// final "/<target>" segment.
const (
	prefixIPSet  = "ipset="
	prefixServer = "server="
	prefixLocal  = "local="
)

// DefaultDirectList is a read-only set of domain suffixes that are dialed
// directly (exit-direct) without ever being queued for approval. It is loaded
// from dnsmasq style lists (ipset=/a.com/x, server=/a.com/127.0.0.1#6053, ...)
// and from Mihomo style lists (DOMAIN,example.com).
type DefaultDirectList struct {
	domains map[string]struct{}
	files   []string
}

// LoadDefaultDirectFiles parses every configured file into one matcher. A path
// that cannot be opened or read is reported with its file name.
func LoadDefaultDirectFiles(paths []string) (*DefaultDirectList, error) {
	d := &DefaultDirectList{domains: make(map[string]struct{}), files: append([]string(nil), paths...)}
	for _, path := range paths {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("open default direct file %s: %w", path, err)
		}
		err = d.loadFile(f)
		closeErr := f.Close()
		if err != nil {
			return nil, fmt.Errorf("read default direct file %s: %w", path, err)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close default direct file %s: %w", path, closeErr)
		}
	}
	return d, nil
}

func (d *DefaultDirectList) loadFile(f *os.File) error {
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		d.parseLine(sc.Text())
	}
	return sc.Err()
}

// parseLine consumes one line. Unknown dnsmasq directives are ignored on
// purpose: the files are shared with dnsmasq and mihomo, so being strict here
// would make a normal router install unusable.
//
// The '#' inside server=/example.com/127.0.0.1#6053 is part of the upstream
// address, not a comment, so only lines that *start* with '#' are skipped.
func (d *DefaultDirectList) parseLine(line string) {
	line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
	if line == "" || strings.HasPrefix(line, "#") {
		return
	}
	switch {
	case strings.HasPrefix(line, prefixIPSet):
		d.addSegments(strings.TrimPrefix(line, prefixIPSet))
		return
	case strings.HasPrefix(line, prefixServer):
		d.addSegments(strings.TrimPrefix(line, prefixServer))
		return
	case strings.HasPrefix(line, prefixLocal):
		d.addSegments(strings.TrimPrefix(line, prefixLocal))
		return
	case strings.ContainsRune(line, '='):
		// bogus-nxdomain=, address=, cache-size=, ... : not ours to interpret.
		return
	}
	upper := strings.ToUpper(line)
	switch {
	case strings.HasPrefix(upper, "DOMAIN-SUFFIX,"):
		d.addDomain(strings.TrimSpace(line[len("DOMAIN-SUFFIX,"):]), false)
	case strings.HasPrefix(upper, "DOMAIN,"):
		d.addDomain(strings.TrimSpace(line[len("DOMAIN,"):]), false)
	case strings.ContainsRune(line, ','):
		// Other Mihomo provider types (DOMAIN-KEYWORD, IP-CIDR, GEOIP, ...)
		// use commas too but are not domain lists.
		return
	default:
		// Plain hosts file / domain list line, optionally prefixed with +. *. or .
		d.addDomain(line, true)
	}
}

// addSegments parses "/<d1>[/<d2>...]/<target>" after the directive prefix and
// collects the domain segments.
func (d *DefaultDirectList) addSegments(rest string) {
	segs := strings.Split(rest, "/")
	// segs[0] is empty for "ipset=/a.com/set"; trailing empty segments are
	// harmless because empty segments are skipped.
	if len(segs) > 1 {
		segs = segs[:len(segs)-1] // drop the final set name / upstream
	}
	for _, seg := range segs {
		if seg = strings.TrimSpace(seg); seg == "" {
			continue
		}
		d.addDomain(seg, false)
	}
}

// addDomain normalizes one domain and inserts it. requireDot rejects bare
// single-label entries, which would otherwise match far too much.
func (d *DefaultDirectList) addDomain(raw string, requireDot bool) {
	raw = strings.TrimSpace(raw)
	for {
		if strings.HasPrefix(raw, "+.") || strings.HasPrefix(raw, "*.") {
			raw = raw[2:]
			continue
		}
		if strings.HasPrefix(raw, ".") {
			raw = raw[1:]
			continue
		}
		if strings.HasPrefix(raw, "+") || strings.HasPrefix(raw, "*") {
			raw = raw[1:]
			continue
		}
		break
	}
	host := strings.Trim(strings.ToLower(raw), ".")
	if host == "" || len(host) > 253 {
		return
	}
	if strings.ContainsAny(host, " \t/?#,;") {
		return
	}
	if requireDot && !strings.ContainsRune(host, '.') {
		return
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return
		}
	}
	d.domains[host] = struct{}{}
}

// Matches reports whether host equals or is a subdomain of a listed suffix.
// The receiver may be nil. The suffix walk is O(number of labels) and does not
// allocate: parent names are subslices of the input string.
func (d *DefaultDirectList) Matches(host string) bool {
	if d == nil || len(d.domains) == 0 {
		return false
	}
	s := trimTrailingDots(lowerASCII(strings.TrimSpace(host)))
	if s == "" {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return false
	}
	for {
		if _, ok := d.domains[s]; ok {
			return true
		}
		i := strings.IndexByte(s, '.')
		if i < 0 || i == len(s)-1 {
			return false
		}
		s = s[i+1:]
	}
}

// Count returns the number of loaded domain suffixes.
func (d *DefaultDirectList) Count() int {
	if d == nil {
		return 0
	}
	return len(d.domains)
}

// Files returns the configured paths (copied, so callers cannot mutate them).
func (d *DefaultDirectList) Files() []string {
	if d == nil {
		return nil
	}
	return append([]string(nil), d.files...)
}

// lowerASCII lowercases only when needed, avoiding an allocation for the
// common already-lowercase case.
func lowerASCII(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			return strings.ToLower(s)
		}
	}
	return s
}

func trimTrailingDots(s string) string {
	for len(s) > 0 && s[len(s)-1] == '.' {
		s = s[:len(s)-1]
	}
	return s
}

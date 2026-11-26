package sniff

import (
	"bytes"
	"net"
	"net/netip"
	"strings"
)

var httpMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "DELETE": true,
	"HEAD": true, "OPTIONS": true, "PATCH": true, "CONNECT": true,
}

// ParseHTTPHost extracts a host from the request line (CONNECT) or the Host
// header of a plaintext HTTP/1.x request.
func ParseHTTPHost(b []byte) (string, bool) {
	end := bytes.Index(b, []byte("\r\n\r\n"))
	if end < 0 {
		end = bytes.Index(b, []byte("\n\n"))
		if end < 0 {
			return "", false
		}
	}
	head := b[:end]
	lineEnd := bytes.IndexByte(head, '\n')
	var headerBlock []byte
	if lineEnd < 0 {
		lineEnd = len(head)
	} else {
		headerBlock = head[lineEnd+1:]
	}
	parts := strings.Fields(strings.TrimRight(string(head[:lineEnd]), "\r"))
	if len(parts) < 2 || !httpMethods[parts[0]] {
		return "", false
	}
	// CONNECT authority-form is authoritative.
	if parts[0] == "CONNECT" {
		host, ok := splitAuthority(parts[1])
		if !ok {
			return "", false
		}
		return normalizeHTTPHost(host)
	}
	for _, line := range strings.Split(string(headerBlock), "\n") {
		line = strings.TrimRight(line, "\r")
		if len(line) < 5 {
			continue
		}
		if !strings.EqualFold(line[:5], "host:") {
			continue
		}
		host, ok := splitAuthority(strings.TrimSpace(line[5:]))
		if !ok {
			return "", false
		}
		return normalizeHTTPHost(host)
	}
	return "", false
}

func splitAuthority(a string) (string, bool) {
	a = strings.TrimSpace(a)
	if a == "" {
		return "", false
	}
	if host, _, err := net.SplitHostPort(a); err == nil {
		return host, host != ""
	}
	if strings.HasPrefix(a, "[") {
		if host, ok := strings.CutSuffix(a, "]"); ok {
			return strings.TrimPrefix(host, "["), true
		}
		return "", false
	}
	if strings.Count(a, ":") > 1 {
		// Unbracketed IPv6 is ambiguous; accept it verbatim.
		return a, true
	}
	return a, true
}

func normalizeHTTPHost(h string) (string, bool) {
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	if h == "" || len(h) > 253 {
		return "", false
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.String(), true
	}
	return NormalizeHostname(h)
}

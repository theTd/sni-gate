// Package sniff inspects the first bytes of a flow without terminating TLS.
package sniff

import (
	"net/netip"
)

// Attribution describes how a host name was discovered.
type Attribution string

const (
	AttrTLSSNI   Attribution = "tls_sni"
	AttrQUICSNI  Attribution = "quic_sni"
	AttrHTTPHost Attribution = "http_host"
	AttrECHOuter Attribution = "ech_outer"
	AttrIPOnly   Attribution = "ip_only"
	// AttrSTUN marks an RFC 5389 STUN flow. It carries no host name, so the gate
	// decides it by the dedicated stun_action policy instead of ip_only_action.
	AttrSTUN Attribution = "stun"
)

// Protocol values carried in Result.
const (
	ProtoTLS  = "tls"
	ProtoHTTP = "http"
	ProtoQUIC = "quic"
	ProtoSTUN = "stun"
)

// Result is the outcome of a non-intrusive peek.
type Result struct {
	Host        string      `json:"host"`
	Protocol    string      `json:"protocol"`
	Attribution Attribution `json:"attribution"`
	RawLen      int         `json:"raw_len"`
}

// SniffTCP classifies the beginning of a TCP stream.
func SniffTCP(b []byte) (res Result) {
	res = Result{RawLen: len(b), Attribution: AttrIPOnly}
	defer recoverResult(&res)
	if len(b) == 0 {
		return res
	}
	if info, ok := ParseTLSClientHello(b); ok {
		res.Protocol = ProtoTLS
		res.Host = info.Host
		switch {
		case info.ECH:
			res.Attribution = AttrECHOuter
		case info.SNI && info.Host != "":
			res.Attribution = AttrTLSSNI
		}
		return res
	}
	if host, ok := ParseHTTPHost(b); ok {
		res.Protocol = ProtoHTTP
		res.Host = host
		res.Attribution = AttrHTTPHost
		if _, err := netip.ParseAddr(host); err == nil {
			res.Attribution = AttrIPOnly
		}
		return res
	}
	// STUN is checked after TLS and HTTP so an ordinary TLS client hello or HTTP
	// request can never be reclassified. TURN/TCP and WebRTC STUN arrive either
	// raw or RFC 4571 framed.
	if IsSTUNTCP(b) {
		res.Protocol = ProtoSTUN
		res.Attribution = AttrSTUN
		return res
	}
	return res
}

// SniffUDP classifies a UDP datagram. QUIC is attempted for QUIC-ish ports and
// whenever the header advertises a supported QUIC version.
func SniffUDP(b []byte, dstPort int) (res Result) {
	res = Result{RawLen: len(b), Attribution: AttrIPOnly}
	defer recoverResult(&res)
	if len(b) < 7 {
		return res
	}
	// STUN must be detected before the QUIC port filter: WebRTC sends binding
	// requests to arbitrary ports (3478, 19302, ephemeral TURN ports), so a port
	// check first would let them fall through as pure IP.
	if IsSTUN(b) {
		res.Protocol = ProtoSTUN
		res.Attribution = AttrSTUN
		return res
	}
	if dstPort != 443 && dstPort != 8443 {
		return res
	}
	info, _, ok := ParseQUICInitial(b)
	if !ok {
		return res
	}
	res.Protocol = ProtoQUIC
	res.Host = info.Host
	switch {
	case info.ECH:
		res.Attribution = AttrECHOuter
	case info.SNI && info.Host != "":
		res.Attribution = AttrQUICSNI
	}
	return res
}

func recoverResult(res *Result) {
	if recover() != nil {
		*res = Result{RawLen: res.RawLen, Attribution: AttrIPOnly}
	}
}

// IsKnown reports whether the attribution carries a usable name.
func (a Attribution) IsKnown() bool {
	switch a {
	case AttrTLSSNI, AttrQUICSNI, AttrHTTPHost, AttrECHOuter:
		return true
	}
	return false
}

// QUIC version identifiers for BuildQUICInitial and probe tooling.
const (
	QUICv1 uint32 = quicV1
	QUICv2 uint32 = quicV2
)

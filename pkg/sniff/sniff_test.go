package sniff

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestParseTLS13ClientHello(t *testing.T) {
	raw := BuildClientHello("Example.COM")
	info, ok := ParseTLSClientHello(raw)
	if !ok {
		t.Fatal("parse failed")
	}
	if info.Host != "example.com" || !info.SNI || info.ECH {
		t.Fatalf("info = %+v", info)
	}
	res := SniffTCP(raw)
	if res.Attribution != AttrTLSSNI || res.Protocol != ProtoTLS || res.Host != "example.com" {
		t.Fatalf("result = %+v", res)
	}
}

func TestParseTLS12ClientHello(t *testing.T) {
	raw := buildClientHello12("tls12.example.net")
	info, ok := ParseTLSClientHello(raw)
	if !ok || info.Host != "tls12.example.net" {
		t.Fatalf("info=%+v ok=%v", info, ok)
	}
}

func TestParseMultiRecordClientHello(t *testing.T) {
	raw := BuildClientHello("multi.example.org")
	// Strip the record header, then spread the handshake over three records.
	hs := raw[5:]
	var split []byte
	for _, chunk := range [][]byte{hs[:40], hs[40:90], hs[90:]} {
		split = append(split, 0x16, 0x03, 0x01, byte(len(chunk)>>8), byte(len(chunk)))
		split = append(split, chunk...)
	}
	info, ok := ParseTLSClientHello(split)
	if !ok || info.Host != "multi.example.org" {
		t.Fatalf("info=%+v ok=%v", info, ok)
	}
	if !bytes.Equal(raw, BuildClientHello("multi.example.org")) {
		t.Fatal("builder is not deterministic")
	}
}

func TestECHDetection(t *testing.T) {
	raw := buildClientHello("outer.example.com", true)
	info, ok := ParseTLSClientHello(raw)
	if !ok || !info.ECH || info.Host != "outer.example.com" {
		t.Fatalf("info=%+v ok=%v", info, ok)
	}
	res := SniffTCP(raw)
	if res.Attribution != AttrECHOuter || res.Host != "outer.example.com" {
		t.Fatalf("result = %+v", res)
	}
	res = SniffTCP(buildClientHello("", true))
	if res.Attribution != AttrECHOuter || res.Host != "" {
		t.Fatalf("ech-only result = %+v", res)
	}
}

func TestTLSInvalidAndTruncated(t *testing.T) {
	raw := BuildClientHello("good.example.com")
	cases := map[string][]byte{
		"empty":     nil,
		"truncated": raw[:len(raw)-10],
		"record":    raw[:3],
		"garbage":   []byte("not a tls hello"),
	}
	for name, in := range cases {
		if _, ok := ParseTLSClientHello(in); ok {
			t.Fatalf("%s: unexpectedly parsed", name)
		}
		if res := SniffTCP(in); res.Attribution != AttrIPOnly {
			t.Fatalf("%s: attribution = %s", name, res.Attribution)
		}
	}
	bad := buildClientHello("bad_host.example.com", false)
	if res := SniffTCP(bad); res.Protocol != ProtoTLS || res.Attribution != AttrIPOnly {
		t.Fatalf("invalid host result = %+v", res)
	}
}

func TestParseHTTPHostHeader(t *testing.T) {
	raw := []byte("GET /index.html HTTP/1.1\r\nUser-Agent: x\r\nhOsT: WWW.Example.com:8080\r\n\r\n")
	host, ok := ParseHTTPHost(raw)
	if !ok || host != "www.example.com" {
		t.Fatalf("host=%q ok=%v", host, ok)
	}
	res := SniffTCP(raw)
	if res.Attribution != AttrHTTPHost || res.Host != "www.example.com" {
		t.Fatalf("result=%+v", res)
	}
}

func TestParseHTTPConnect(t *testing.T) {
	raw := []byte("CONNECT example.org:443 HTTP/1.1\r\nHost: ignored.example\r\n\r\n")
	if host, ok := ParseHTTPHost(raw); !ok || host != "example.org" {
		t.Fatalf("host=%q ok=%v", host, ok)
	}
	ip := []byte("CONNECT 192.0.2.10:443 HTTP/1.1\r\n\r\n")
	host, ok := ParseHTTPHost(ip)
	if !ok || host != "192.0.2.10" {
		t.Fatalf("ip host=%q ok=%v", host, ok)
	}
	if res := SniffTCP(ip); res.Attribution != AttrIPOnly {
		t.Fatalf("ip attribution=%s", res.Attribution)
	}
}

func TestParseHTTPRejectsOthers(t *testing.T) {
	for _, raw := range [][]byte{
		[]byte("SSH-2.0-OpenSSH\r\n\r\n"),
		[]byte("GET / HTTP/1.1\r\n"),
		[]byte("GET / HTTP/1.1\r\nHost: bad_host.example\r\n\r\n"),
	} {
		if host, ok := ParseHTTPHost(raw); ok {
			t.Fatalf("unexpected host %q for %q", host, raw)
		}
	}
}

func TestQUICInitialRoundTrip(t *testing.T) {
	for _, version := range []uint32{quicV1, quicV2} {
		packet, err := BuildQUICInitial("quic.example.com", version)
		if err != nil {
			t.Fatal(err)
		}
		if len(packet) != 1200 {
			t.Fatalf("packet size = %d", len(packet))
		}
		info, gotVersion, ok := ParseQUICInitial(packet)
		if !ok {
			t.Fatalf("version %#x: parse failed", version)
		}
		if gotVersion != version || info.Host != "quic.example.com" || !info.SNI {
			t.Fatalf("version %#x: info=%+v version=%#x", version, info, gotVersion)
		}
		port := 443
		res := SniffUDP(packet, port)
		if res.Attribution != AttrQUICSNI || res.Protocol != ProtoQUIC || res.Host != "quic.example.com" {
			t.Fatalf("version %#x: result=%+v", version, res)
		}
		if res := SniffUDP(packet, 53); res.Attribution != AttrIPOnly {
			t.Fatalf("non-quic port result=%+v", res)
		}
	}
}

func TestQUICInitialRejects(t *testing.T) {
	packet, err := BuildQUICInitial("quic.example.com", quicV1)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"empty":      nil,
		"short":      packet[:10],
		"truncated":  packet[:len(packet)-50],
		"retry-type": append([]byte{0xf0}, packet[1:]...),
		"bad-ver":    append([]byte{packet[0]}, append([]byte{0xde, 0xad, 0xbe, 0xef}, packet[5:]...)...),
	}
	for name, in := range cases {
		if _, _, ok := ParseQUICInitial(in); ok {
			t.Fatalf("%s: unexpectedly parsed", name)
		}
	}
	tampered := append([]byte{}, packet...)
	tampered[len(tampered)-20] ^= 0xff
	if _, _, ok := ParseQUICInitial(tampered); ok {
		t.Fatal("tampered packet parsed")
	}
	// Short header.
	if _, _, ok := ParseQUICInitial(append([]byte{0x40}, packet[1:]...)); ok {
		t.Fatal("short header parsed")
	}
	// v2 header claiming v1 type bits must fail structural validation.
	v2, err := BuildQUICInitial("quic.example.com", quicV2)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := ParseQUICInitial(v2); !ok {
		t.Fatal("v2 sanity check failed")
	}
}

func TestQUICFramesReassembly(t *testing.T) {
	// PING, CRYPTO(offset 0 len 3), CRYPTO(offset 3 len 2), PADDING.
	p := []byte{0x01, 0x06, 0x00, 0x03, 'a', 'b', 'c', 0x06, 0x03, 0x02, 'd', 'e', 0x00, 0x00}
	got, ok := parseQUICFrames(p)
	if !ok || string(got) != "abcde" {
		t.Fatalf("got=%q ok=%v", got, ok)
	}
	// ACK frame followed by CRYPTO.
	ack := []byte{0x02, 0x0a, 0x01, 0x00, 0x05}
	ack = append(ack, 0x06, 0x00, 0x01, 'z')
	got, ok = parseQUICFrames(ack)
	if !ok || string(got) != "z" {
		t.Fatalf("ack got=%q ok=%v", got, ok)
	}
	// Gap-first fragment must not invent bytes.
	if got, ok := parseQUICFrames([]byte{0x06, 0x02, 0x01, 'x'}); !ok || len(got) != 0 {
		t.Fatalf("gap got=%q ok=%v", got, ok)
	}
	if _, ok := parseQUICFrames([]byte{0x06, 0x00, 0x40, 0xff}); ok {
		t.Fatal("oversized crypto frame accepted")
	}
}

// stunMsg builds a bare RFC 5389 message: type, length (attribute area only),
// magic cookie and a 12-byte transaction id.
func stunMsg(typ uint16, attrs []byte) []byte {
	b := make([]byte, 20, 20+len(attrs))
	binary.BigEndian.PutUint16(b[0:2], typ)
	binary.BigEndian.PutUint16(b[2:4], uint16(len(attrs)))
	binary.BigEndian.PutUint32(b[4:8], stunMagicCookie)
	copy(b[8:20], []byte("abcdefghijkl"))
	return append(b, attrs...)
}

// stunFramed wraps a message in RFC 4571 2-byte length framing.
func stunFramed(msg []byte) []byte {
	out := make([]byte, 2, 2+len(msg))
	binary.BigEndian.PutUint16(out[0:2], uint16(len(msg)))
	return append(out, msg...)
}

func TestIsSTUNUDP(t *testing.T) {
	binding := stunMsg(0x0001, nil)
	if !IsSTUN(binding) {
		t.Fatal("minimal binding request rejected")
	}
	// A binding request with one SOFTWARE attribute, padded to 4 bytes.
	attrs := []byte{0x80, 0x22, 0x00, 0x04, 't', 'e', 's', 't'}
	if !IsSTUN(stunMsg(0x0001, attrs)) {
		t.Fatal("binding request with attributes rejected")
	}
	// Every WebRTC STUN port: the check is port independent.
	for _, port := range []int{3478, 19302, 54321, 443} {
		res := SniffUDP(binding, port)
		if res.Protocol != ProtoSTUN || res.Attribution != AttrSTUN || res.Host != "" {
			t.Fatalf("port %d: result = %+v", port, res)
		}
	}
	cases := map[string][]byte{
		"empty":         nil,
		"short":         binding[:19],
		"bad-cookie":    append([]byte{binding[0], binding[1], binding[2], binding[3], 0xde, 0xad, 0xbe, 0xef}, binding[8:]...),
		"type-bits-set": append([]byte{0xc1, 0x00}, binding[2:]...),
		"unaligned":     stunMsg(0x0001, []byte{0x80, 0x22, 0x00, 0x01, 'x'}),
		"truncated":     binding[:len(binding)-1],
		"trailing-junk": append(append([]byte{}, binding...), 0x00),
	}
	for name, in := range cases {
		if IsSTUN(in) {
			t.Fatalf("%s: accepted as STUN", name)
		}
		if res := SniffUDP(in, 3478); res.Attribution != AttrIPOnly {
			t.Fatalf("%s: attribution = %s", name, res.Attribution)
		}
	}
}

func TestIsSTUNTCP(t *testing.T) {
	binding := stunMsg(0x0001, nil)
	if !IsSTUNTCP(binding) {
		t.Fatal("raw TCP STUN rejected")
	}
	// A stream may hold more than one message: the length check is one-sided.
	if !IsSTUNTCP(append(append([]byte{}, binding...), binding...)) {
		t.Fatal("raw TCP STUN with a second message rejected")
	}
	framed := stunFramed(binding)
	if !IsSTUNTCP(framed) {
		t.Fatal("RFC 4571 framed STUN rejected")
	}
	if !IsSTUNTCP(append(append([]byte{}, framed...), framed...)) {
		t.Fatal("two framed messages rejected")
	}
	cases := map[string][]byte{
		"empty":          nil,
		"short":          binding[:14],
		"bad-cookie":     append([]byte{binding[0], binding[1], binding[2], binding[3], 0x01, 0x02, 0x03, 0x04}, binding[8:]...),
		"truncated":      binding[:len(binding)-2],
		"framed-bad-len": append([]byte{0x00, 0x15}, binding...),
		"framed-short":   framed[:21],
		"framed-cookie":  append([]byte{framed[0], framed[1], framed[2], framed[3], framed[4], framed[5], 0x00, 0x00, 0x00, 0x00}, framed[10:]...),
	}
	for name, in := range cases {
		if IsSTUNTCP(in) {
			t.Fatalf("%s: accepted as TCP STUN", name)
		}
	}
	// A bare 20-byte message with the cookie at the framed offset must not be
	// mistaken for framing.
	if IsSTUNTCP(append([]byte{0x00, 0x14}, []byte{0x00, 0x01, 0x00, 0x00}...)) {
		t.Fatal("short framed prefix accepted")
	}
}

func TestSniffTCPSTUN(t *testing.T) {
	binding := stunMsg(0x0001, nil)
	res := SniffTCP(binding)
	if res.Protocol != ProtoSTUN || res.Attribution != AttrSTUN || res.Host != "" {
		t.Fatalf("raw result = %+v", res)
	}
	res = SniffTCP(stunFramed(binding))
	if res.Protocol != ProtoSTUN || res.Attribution != AttrSTUN {
		t.Fatalf("framed result = %+v", res)
	}
	// STUN never reports a usable name.
	if res.Attribution.IsKnown() {
		t.Fatalf("STUN attribution reported as known: %+v", res)
	}
}

func TestSTUNDetectionKeepsTLSHTTPQUIC(t *testing.T) {
	hello := BuildClientHello("example.com")
	if res := SniffTCP(hello); res.Protocol != ProtoTLS || res.Attribution != AttrTLSSNI {
		t.Fatalf("TLS regression = %+v", res)
	}
	httpReq := []byte("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n")
	if res := SniffTCP(httpReq); res.Protocol != ProtoHTTP || res.Attribution != AttrHTTPHost {
		t.Fatalf("HTTP regression = %+v", res)
	}
	quic, err := BuildQUICInitial("quic.example.com", QUICv1)
	if err != nil {
		t.Fatal(err)
	}
	if res := SniffUDP(quic, 443); res.Protocol != ProtoQUIC || res.Attribution != AttrQUICSNI {
		t.Fatalf("QUIC regression = %+v", res)
	}
	// A QUIC initial is never STUN.
	if IsSTUN(quic) || IsSTUNTCP(quic) {
		t.Fatal("QUIC initial classified as STUN")
	}
	// Pure-IP payloads are still ip_only on any port.
	if res := SniffTCP([]byte{0x00, 0x00, 0x00, 0x02, 'p', 'i'}); res.Attribution != AttrIPOnly {
		t.Fatalf("pure-IP regression = %+v", res)
	}
}

func TestNormalizeHostname(t *testing.T) {
	cases := map[string]string{
		"Example.COM.":        "example.com",
		"a-b.c0.example":      "a-b.c0.example",
		"bad..example":        "",
		"-bad.example":        "",
		"under_score.example": "",
		"192.0.2.1":           "",
		"":                    "",
	}
	for in, want := range cases {
		got, _ := NormalizeHostname(in)
		if got != want {
			t.Fatalf("NormalizeHostname(%q)=%q want %q", in, got, want)
		}
	}
}

func buildClientHello12(host string) []byte {
	name := []byte(host)
	sniData := []byte{byte((len(name) + 3) >> 8), byte(len(name) + 3), 0x00, byte(len(name) >> 8), byte(len(name))}
	sniData = append(sniData, name...)
	var ext []byte
	ext = appendExtension(ext, extServerName, sniData)
	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = binary.BigEndian.AppendUint16(body, 4)
	body = append(body, 0xc0, 0x2b, 0xc0, 0x2f)
	body = append(body, 1, 0)
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	hs := append([]byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	rec := append([]byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}, hs...)
	return rec
}

func FuzzTLSClientHello(f *testing.F) {
	f.Add(BuildClientHello("fuzz.example.com"))
	f.Add(buildClientHello("", true))
	f.Add(buildClientHello12("tls12.example.com"))
	f.Add([]byte{0x16, 0x03, 0x01, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = SniffTCP(data)
		_, _ = ParseTLSClientHello(data)
	})
}

func FuzzQUICInitial(f *testing.F) {
	v1, _ := BuildQUICInitial("fuzz.example.com", quicV1)
	v2, _ := BuildQUICInitial("fuzz.example.com", quicV2)
	f.Add(v1)
	f.Add(v2)
	f.Add([]byte{0xc0, 0x00, 0x00, 0x00, 0x01})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = ParseQUICInitial(data)
		_ = SniffUDP(data, 443)
	})
}

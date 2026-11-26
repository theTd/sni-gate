package sniff

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

const (
	tlsRecordHandshake      = 0x16
	tlsHandshakeClientHello = 0x01
	extServerName           = 0x0000
	extECH                  = 0xfe0d
)

// TLSInfo is the extracted ClientHello metadata.
type TLSInfo struct {
	Version uint16 `json:"version"`
	Host    string `json:"host"`
	SNI     bool   `json:"sni"`
	ECH     bool   `json:"ech"`
}

// ParseTLSClientHello parses a ClientHello carried either in TLS records or as
// a bare handshake message (QUIC CRYPTO stream). It never retains or mutates b.
func ParseTLSClientHello(b []byte) (TLSInfo, bool) {
	hs, ok := gatherClientHello(b)
	if !ok {
		return TLSInfo{}, false
	}
	return parseClientHello(hs)
}

// gatherClientHello reassembles a ClientHello that may span several TLS
// records, then returns the complete handshake message.
func gatherClientHello(b []byte) ([]byte, bool) {
	if len(b) == 0 {
		return nil, false
	}
	if b[0] != tlsRecordHandshake {
		if b[0] != tlsHandshakeClientHello || len(b) < 4 {
			return nil, false
		}
		bodyLen := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
		if bodyLen == 0 || len(b) < 4+bodyLen {
			return nil, false
		}
		return b[:4+bodyLen], true
	}
	var msg []byte
	for off := 0; off < len(b); {
		if off+5 > len(b) {
			return nil, false
		}
		if b[off] != tlsRecordHandshake || b[off+1] != 0x03 {
			return nil, false
		}
		n := int(binary.BigEndian.Uint16(b[off+3 : off+5]))
		if n == 0 || off+5+n > len(b) {
			return nil, false
		}
		msg = append(msg, b[off+5:off+5+n]...)
		off += 5 + n
		if len(msg) < 4 {
			continue
		}
		if msg[0] != tlsHandshakeClientHello {
			return nil, false
		}
		bodyLen := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
		if bodyLen == 0 {
			return nil, false
		}
		if len(msg) >= 4+bodyLen {
			return msg[:4+bodyLen], true
		}
	}
	return nil, false
}

func parseClientHello(hs []byte) (TLSInfo, bool) {
	if len(hs) < 4 || hs[0] != tlsHandshakeClientHello {
		return TLSInfo{}, false
	}
	bodyLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if bodyLen < 34 || len(hs) < 4+bodyLen {
		return TLSInfo{}, false
	}
	r := &cursor{b: hs[4 : 4+bodyLen]}
	info := TLSInfo{Version: r.u16()}
	r.skip(32) // random
	r.skip(int(r.u8()))
	r.skip(int(r.u16())) // cipher suites
	r.skip(int(r.u8()))  // compression methods
	if r.err || r.remaining() == 0 {
		return TLSInfo{}, false
	}
	extLen := int(r.u16())
	if extLen > r.remaining() {
		return TLSInfo{}, false
	}
	for end := r.off + extLen; r.off < end; {
		typ := r.u16()
		data, ok := r.vec16()
		if !ok {
			return TLSInfo{}, false
		}
		switch typ {
		case extServerName:
			if host, ok := parseSNI(data); ok {
				info.Host = host
				info.SNI = true
			}
		case extECH:
			info.ECH = true
		}
	}
	if r.err {
		return TLSInfo{}, false
	}
	return info, true
}

func parseSNI(data []byte) (string, bool) {
	if len(data) < 2 {
		return "", false
	}
	listLen := int(binary.BigEndian.Uint16(data[:2]))
	if listLen > len(data)-2 {
		return "", false
	}
	list := data[2 : 2+listLen]
	for off := 0; off+3 <= len(list); {
		typ := list[off]
		n := int(binary.BigEndian.Uint16(list[off+1 : off+3]))
		off += 3
		if off+n > len(list) {
			return "", false
		}
		if typ == 0 {
			return NormalizeHostname(string(list[off : off+n]))
		}
		off += n
	}
	return "", false
}

// NormalizeHostname lowercases and validates a DNS name. IP literals and
// malformed names are rejected.
func NormalizeHostname(h string) (string, bool) {
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	if h == "" || len(h) > 253 {
		return "", false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return "", false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 {
			return "", false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := range len(label) {
			c := label[i]
			if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' {
				continue
			}
			return "", false
		}
	}
	return h, true
}

type cursor struct {
	b   []byte
	off int
	err bool
}

func (c *cursor) remaining() int { return len(c.b) - c.off }

func (c *cursor) skip(n int) {
	if c.err {
		return
	}
	if n < 0 || n > c.remaining() {
		c.err = true
		c.off = len(c.b)
		return
	}
	c.off += n
}

func (c *cursor) bytes(n int) []byte {
	if c.err || n < 0 || n > c.remaining() {
		c.err = true
		return nil
	}
	out := c.b[c.off : c.off+n]
	c.off += n
	return out
}

func (c *cursor) u8() byte {
	b := c.bytes(1)
	if b == nil {
		return 0
	}
	return b[0]
}

func (c *cursor) u16() uint16 {
	b := c.bytes(2)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

func (c *cursor) vec16() ([]byte, bool) {
	n := int(c.u16())
	if c.err || n > c.remaining() {
		return nil, false
	}
	return c.bytes(n), true
}

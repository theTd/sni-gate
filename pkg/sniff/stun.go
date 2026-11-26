package sniff

import "encoding/binary"

// stunMagicCookie is the RFC 5389 magic cookie. Its presence in bytes 4..8 (raw
// STUN) or 6..10 (RFC 4571 framed STUN) is what separates a STUN binding from
// arbitrary UDP noise on a random port.
const stunMagicCookie uint32 = 0x2112A442

// stunHeaderLen is the fixed part of a STUN message before the attribute list.
const stunHeaderLen = 20

// IsSTUN reports whether b is a complete RFC 5389 STUN message carried in one UDP
// datagram. The first two bits of every STUN message are zero, the length field
// is the attribute area only (so the datagram must be exactly 20+length bytes),
// and attributes are 4-byte aligned.
func IsSTUN(b []byte) bool {
	if len(b) < stunHeaderLen {
		return false
	}
	if b[0]&0xC0 != 0 {
		return false
	}
	if binary.BigEndian.Uint32(b[4:8]) != stunMagicCookie {
		return false
	}
	msgLen := int(binary.BigEndian.Uint16(b[2:4]))
	if msgLen%4 != 0 {
		return false
	}
	return stunHeaderLen+msgLen == len(b)
}

// IsSTUNTCP reports whether the beginning of a TCP stream looks like STUN. Two
// framings occur in practice: a bare STUN message (TURN over TCP, some WebRTC
// stacks) and RFC 4571 length-prefixed framing (2-byte length, then the message),
// which is what TURN/TCP and WebRTC TURN-TLS use. The stream may hold more bytes
// than the message, so the length check is one-sided.
func IsSTUNTCP(b []byte) bool {
	// Raw RFC 5389 message.
	if len(b) >= stunHeaderLen && b[0]&0xC0 == 0 &&
		binary.BigEndian.Uint32(b[4:8]) == stunMagicCookie {
		msgLen := int(binary.BigEndian.Uint16(b[2:4]))
		if msgLen%4 == 0 && stunHeaderLen+msgLen <= len(b) {
			return true
		}
	}
	// RFC 4571: uint16 length prefix followed by the STUN message.
	if len(b) >= stunHeaderLen+2 && b[2]&0xC0 == 0 &&
		binary.BigEndian.Uint32(b[6:10]) == stunMagicCookie {
		msgLen := int(binary.BigEndian.Uint16(b[4:6]))
		if msgLen%4 == 0 && int(binary.BigEndian.Uint16(b[0:2])) == stunHeaderLen+msgLen {
			return true
		}
	}
	return false
}

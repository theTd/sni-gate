package sniff

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"sort"
)

const (
	quicV1 uint32 = 0x00000001
	quicV2 uint32 = 0x6b3343cf

	quicFramePadding = 0x00
	quicFramePing    = 0x01
	quicFrameACK     = 0x02
	quicFrameACKECN  = 0x03
	quicFrameCrypto  = 0x06
)

var (
	initialSaltV1 = []byte{
		0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
		0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
		0xcc, 0xbb, 0x7f, 0x0a,
	}
	initialSaltV2 = []byte{
		0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb,
		0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
		0xf9, 0xbd, 0x2e, 0xd9, 0x19,
	}
)

// ParseQUICInitial decrypts a QUIC v1/v2 Initial packet using the RFC 9001 /
// RFC 9369 initial keys and parses the embedded TLS ClientHello. Retry,
// unsupported versions, malformed and truncated packets yield ok=false.
func ParseQUICInitial(b []byte) (TLSInfo, uint32, bool) {
	if len(b) < 7 || b[0]&0x80 == 0 || b[0]&0x40 == 0 {
		return TLSInfo{}, 0, false
	}
	version := binary.BigEndian.Uint32(b[1:5])
	var initialType byte
	switch version {
	case quicV1:
		initialType = 0x00
	case quicV2:
		initialType = 0x10
	default:
		return TLSInfo{}, version, false
	}
	if b[0]&0x30 != initialType {
		return TLSInfo{}, version, false
	}
	off := 5
	if off >= len(b) {
		return TLSInfo{}, version, false
	}
	dcidLen := int(b[off])
	off++
	if dcidLen == 0 || off+dcidLen > len(b) {
		return TLSInfo{}, version, false
	}
	dcid := b[off : off+dcidLen]
	off += dcidLen
	if off >= len(b) {
		return TLSInfo{}, version, false
	}
	scidLen := int(b[off])
	off++
	if off+scidLen > len(b) {
		return TLSInfo{}, version, false
	}
	off += scidLen
	tokenLen, n, ok := readVarint(b, off)
	if !ok || tokenLen > uint64(len(b)-off-n) {
		return TLSInfo{}, version, false
	}
	off += n + int(tokenLen)
	length, n, ok := readVarint(b, off)
	if !ok || length < 20 || length > uint64(len(b)-off-n) {
		return TLSInfo{}, version, false
	}
	off += n
	pnOffset := off
	end := off + int(length)
	if pnOffset+4+16 > end {
		return TLSInfo{}, version, false
	}
	keys := initialKeys(version, dcid)
	hpBlock, err := aes.NewCipher(keys.hp)
	if err != nil {
		return TLSInfo{}, version, false
	}
	var mask [16]byte
	hpBlock.Encrypt(mask[:], b[pnOffset+4:pnOffset+20])
	first := b[0] ^ (mask[0] & 0x0f)
	pnLen := int(first&0x03) + 1
	if pnOffset+pnLen+16 > end {
		return TLSInfo{}, version, false
	}
	pn := make([]byte, pnLen)
	for i := range pnLen {
		pn[i] = b[pnOffset+i] ^ mask[1+i]
	}
	aad := make([]byte, pnOffset+pnLen)
	copy(aad, b[:pnOffset])
	aad[0] = first
	copy(aad[pnOffset:], pn)

	aeadBlock, err := aes.NewCipher(keys.key)
	if err != nil {
		return TLSInfo{}, version, false
	}
	aead, err := cipher.NewGCM(aeadBlock)
	if err != nil {
		return TLSInfo{}, version, false
	}
	var nonce [12]byte
	copy(nonce[:], keys.iv)
	for i := range pnLen {
		nonce[len(nonce)-pnLen+i] ^= pn[i]
	}
	payload, err := aead.Open(nil, nonce[:], b[pnOffset+pnLen:end], aad)
	if err != nil {
		return TLSInfo{}, version, false
	}
	crypto, ok := parseQUICFrames(payload)
	if !ok || len(crypto) == 0 {
		return TLSInfo{}, version, false
	}
	info, ok := ParseTLSClientHello(crypto)
	if !ok {
		return TLSInfo{}, version, false
	}
	return info, version, true
}

func readVarint(b []byte, off int) (uint64, int, bool) {
	if off < 0 || off >= len(b) {
		return 0, 0, false
	}
	switch b[off] >> 6 {
	case 0:
		return uint64(b[off] & 0x3f), 1, true
	case 1:
		if off+2 > len(b) {
			return 0, 0, false
		}
		return uint64(b[off]&0x3f)<<8 | uint64(b[off+1]), 2, true
	case 2:
		if off+4 > len(b) {
			return 0, 0, false
		}
		return uint64(b[off]&0x3f)<<24 | uint64(b[off+1])<<16 | uint64(b[off+2])<<8 | uint64(b[off+3]), 4, true
	default:
		if off+8 > len(b) {
			return 0, 0, false
		}
		var v uint64
		for i := range 8 {
			v = v<<8 | uint64(b[off+i])
		}
		return v & 0x3fffffffffffffff, 8, true
	}
}

type cryptoFragment struct {
	offset uint64
	data   []byte
}

// parseQUICFrames walks frames that may appear in an Initial packet and
// returns the contiguous CRYPTO stream starting at offset zero.
func parseQUICFrames(p []byte) ([]byte, bool) {
	var frags []cryptoFragment
	off := 0
	for off < len(p) {
		typ, n, ok := readVarint(p, off)
		if !ok {
			return nil, false
		}
		off += n
		switch typ {
		case quicFramePadding, quicFramePing:
			continue
		case quicFrameACK, quicFrameACKECN:
			// largest ack, ack delay
			for range 2 {
				if _, n, ok = readVarint(p, off); !ok {
					return nil, false
				}
				off += n
			}
			ranges, n, ok := readVarint(p, off) // ack range count
			if !ok {
				return nil, false
			}
			off += n
			if _, n, ok = readVarint(p, off); !ok { // first ack range
				return nil, false
			}
			off += n
			for range ranges {
				for range 2 { // gap, range
					_, n, ok = readVarint(p, off)
					if !ok {
						return nil, false
					}
					off += n
				}
			}
			if typ == quicFrameACKECN {
				for range 3 { // ect0, ect1, ce
					_, n, ok = readVarint(p, off)
					if !ok {
						return nil, false
					}
					off += n
				}
			}
		case quicFrameCrypto:
			cOff, n, ok := readVarint(p, off)
			if !ok {
				return nil, false
			}
			off += n
			cLen, n, ok := readVarint(p, off)
			if !ok {
				return nil, false
			}
			off += n
			if cLen > uint64(len(p)-off) {
				return nil, false
			}
			frags = append(frags, cryptoFragment{offset: cOff, data: p[off : off+int(cLen)]})
			off += int(cLen)
		default:
			// Initial packets should only carry padding/ping/ack/crypto.
			return assembleCrypto(frags), len(frags) > 0
		}
	}
	return assembleCrypto(frags), true
}

func assembleCrypto(frags []cryptoFragment) []byte {
	if len(frags) == 0 {
		return nil
	}
	sort.SliceStable(frags, func(i, j int) bool { return frags[i].offset < frags[j].offset })
	var out []byte
	for _, f := range frags {
		start := uint64(len(out))
		if f.offset > start {
			break
		}
		if f.offset+uint64(len(f.data)) <= start {
			continue
		}
		out = append(out, f.data[start-f.offset:]...)
	}
	return out
}

type quicKeys struct {
	key []byte
	iv  []byte
	hp  []byte
}

func initialKeys(version uint32, dcid []byte) quicKeys {
	salt, keyLabel, ivLabel, hpLabel := initialSaltV1, "quic key", "quic iv", "quic hp"
	if version == quicV2 {
		salt, keyLabel, ivLabel, hpLabel = initialSaltV2, "quicv2 key", "quicv2 iv", "quicv2 hp"
	}
	initial := hkdfExtract(salt, dcid)
	client := hkdfExpandLabel(initial, "client in", 32)
	return quicKeys{
		key: hkdfExpandLabel(client, keyLabel, 16),
		iv:  hkdfExpandLabel(client, ivLabel, 12),
		hp:  hkdfExpandLabel(client, hpLabel, 16),
	}
}

func hkdfExtract(salt, ikm []byte) []byte {
	m := hmac.New(sha256.New, salt)
	m.Write(ikm)
	return m.Sum(nil)
}

func hkdfExpand(prk []byte, info string, length int) []byte {
	out := make([]byte, 0, length+sha256.Size)
	var block []byte
	for counter := byte(1); len(out) < length; counter++ {
		m := hmac.New(sha256.New, prk)
		m.Write(block)
		m.Write([]byte(info))
		m.Write([]byte{counter})
		block = m.Sum(nil)
		out = append(out, block...)
	}
	return out[:length]
}

// hkdfExpandLabel implements TLS 1.3 HKDF-Expand-Label with an empty context.
func hkdfExpandLabel(secret []byte, label string, length int) []byte {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full))
	info = append(info, byte(length>>8), byte(length))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0)
	return hkdfExpand(secret, string(info), length)
}

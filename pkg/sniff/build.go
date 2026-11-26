package sniff

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
)

// BuildClientHello returns a well-formed TLS 1.3 ClientHello record carrying
// the given SNI. It is used by tests, load generation and probe tooling.
func BuildClientHello(host string) []byte {
	return buildClientHello(host, false)
}

func buildClientHello(host string, ech bool) []byte {
	body := make([]byte, 0, 512)
	body = append(body, 0x03, 0x03) // legacy_version
	body = append(body, make([]byte, 32)...)
	sid := make([]byte, 32)
	body = append(body, byte(len(sid)))
	body = append(body, sid...)
	suites := []uint16{0x1301, 0x1302, 0x1303}
	body = binary.BigEndian.AppendUint16(body, uint16(len(suites)*2))
	for _, s := range suites {
		body = binary.BigEndian.AppendUint16(body, s)
	}
	body = append(body, 1, 0) // compression methods
	body = append(body, buildExtensions(host, ech)...)
	hs := []byte{tlsHandshakeClientHello, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := []byte{tlsRecordHandshake, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}
	return append(rec, hs...)
}

func buildExtensions(host string, ech bool) []byte {
	var ext []byte
	if host != "" {
		name := []byte(host)
		list := []byte{0x00, byte(len(name) >> 8), byte(len(name))}
		list = append(list, name...)
		data := []byte{byte(len(list) >> 8), byte(len(list))}
		data = append(data, list...)
		ext = appendExtension(ext, extServerName, data)
	}
	ext = appendExtension(ext, 0x002b, []byte{4, 0x03, 0x04, 0x03, 0x03})
	if ech {
		ext = appendExtension(ext, extECH, []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05})
	}
	out := []byte{byte(len(ext) >> 8), byte(len(ext))}
	return append(out, ext...)
}

func appendExtension(dst []byte, typ uint16, data []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, typ)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(data)))
	return append(dst, data...)
}

// BuildQUICInitial produces a 1200-byte QUIC Initial packet (v1 or v2) whose
// CRYPTO frame contains a ClientHello for host. Used by tests and probe.
func BuildQUICInitial(host string, version uint32) ([]byte, error) {
	dcid := []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}
	scid := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	first := byte(0xc0)
	switch version {
	case quicV1:
		first |= 0x03
	case quicV2:
		first |= 0x10 | 0x03
	default:
		return nil, errors.New("unsupported QUIC version")
	}
	hello := buildClientHello(host, false)
	frame := []byte{quicFrameCrypto, 0x00}
	frame = appendVarint2(frame, len(hello))
	frame = append(frame, hello...)

	const pnLen = 4
	headerLen := 1 + 4 + 1 + len(dcid) + 1 + len(scid) + 1 + 2 + pnLen
	pad := 1200 - (headerLen + len(frame) + 16)
	if pad < 0 {
		pad = 0
	}
	payload := append(frame, make([]byte, pad)...)
	length := pnLen + len(payload) + 16

	header := []byte{first}
	header = binary.BigEndian.AppendUint32(header, version)
	header = append(header, byte(len(dcid)))
	header = append(header, dcid...)
	header = append(header, byte(len(scid)))
	header = append(header, scid...)
	header = append(header, 0x00) // token length
	header = appendVarint2(header, length)
	pn := []byte{0x00, 0x00, 0x00, 0x02}

	keys := initialKeys(version, dcid)
	block, err := aes.NewCipher(keys.key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	var nonce [12]byte
	copy(nonce[:], keys.iv)
	for i := range pnLen {
		nonce[len(nonce)-pnLen+i] ^= pn[i]
	}
	aad := append(append([]byte{}, header...), pn...)
	sealed := aead.Seal(nil, nonce[:], payload, aad)

	packet := append(aad, sealed...)
	hpBlock, err := aes.NewCipher(keys.hp)
	if err != nil {
		return nil, err
	}
	pnOffset := len(header)
	var mask [16]byte
	hpBlock.Encrypt(mask[:], packet[pnOffset+4:pnOffset+20])
	packet[0] ^= mask[0] & 0x0f
	for i := range pnLen {
		packet[pnOffset+i] ^= mask[1+i]
	}
	return packet, nil
}

func appendVarint2(dst []byte, v int) []byte {
	return append(dst, byte(0x40|(v>>8)&0x3f), byte(v))
}

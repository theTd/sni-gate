package gate

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"
)

const (
	socksVersion     = 0x05
	socksCmdConnect  = 0x01
	socksCmdUDPAssoc = 0x03
	socksAtypIPv4    = 0x01
	socksAtypDomain  = 0x03
	socksAtypIPv6    = 0x04
)

// DialSOCKS5 opens a CONNECT tunnel. When domain is set it is sent with
// ATYP=domain (required for destination overrides), otherwise dst is used.
func DialSOCKS5(ctx context.Context, proxy, domain string, dst netip.AddrPort, timeout time.Duration) (*net.TCPConn, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", proxy)
	if err != nil {
		return nil, fmt.Errorf("dial socks5 %s: %w", proxy, err)
	}
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		conn.Close()
		return nil, errors.New("socks5 dial did not return TCP")
	}
	if timeout > 0 {
		_ = tcp.SetDeadline(time.Now().Add(timeout))
	}
	if err := socksHandshake(tcp); err != nil {
		tcp.Close()
		return nil, err
	}
	if _, err := socksRequest(tcp, socksCmdConnect, domain, dst); err != nil {
		tcp.Close()
		return nil, err
	}
	_ = tcp.SetDeadline(time.Time{})
	return tcp, nil
}

func socksHandshake(c net.Conn) error {
	if _, err := c.Write([]byte{socksVersion, 1, 0x00}); err != nil {
		return fmt.Errorf("socks5 greeting: %w", err)
	}
	var rep [2]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		return fmt.Errorf("socks5 greeting reply: %w", err)
	}
	if rep[0] != socksVersion || rep[1] != 0x00 {
		return fmt.Errorf("socks5 auth rejected: %x", rep)
	}
	return nil
}

func socksRequest(c net.Conn, cmd byte, domain string, dst netip.AddrPort) (netip.AddrPort, error) {
	req := []byte{socksVersion, cmd, 0x00}
	switch {
	case domain != "":
		if len(domain) > 255 {
			return netip.AddrPort{}, errors.New("socks5 domain too long")
		}
		req = append(req, socksAtypDomain, byte(len(domain)))
		req = append(req, domain...)
	case dst.Addr().Is4():
		req = append(req, socksAtypIPv4)
		a := dst.Addr().As4()
		req = append(req, a[:]...)
	case dst.Addr().Is6():
		req = append(req, socksAtypIPv6)
		a := dst.Addr().As16()
		req = append(req, a[:]...)
	default:
		return netip.AddrPort{}, errors.New("socks5 target address is invalid")
	}
	req = binary.BigEndian.AppendUint16(req, uint16(dst.Port()))
	if _, err := c.Write(req); err != nil {
		return netip.AddrPort{}, fmt.Errorf("socks5 request: %w", err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(c, reply); err != nil {
		return netip.AddrPort{}, fmt.Errorf("socks5 reply: %w", err)
	}
	if reply[0] != socksVersion || reply[1] != 0x00 {
		return netip.AddrPort{}, fmt.Errorf("socks5 connect rejected: code %d", reply[1])
	}
	return readSocksAddr(c, reply[3])
}

func readSocksAddr(c io.Reader, atyp byte) (netip.AddrPort, error) {
	var addr netip.Addr
	switch atyp {
	case socksAtypIPv4:
		var b [4]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return netip.AddrPort{}, err
		}
		addr = netip.AddrFrom4(b)
	case socksAtypIPv6:
		var b [16]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return netip.AddrPort{}, err
		}
		addr = netip.AddrFrom16(b)
	case socksAtypDomain:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return netip.AddrPort{}, err
		}
		name := make([]byte, l[0])
		if _, err := io.ReadFull(c, name); err != nil {
			return netip.AddrPort{}, err
		}
		if a, err := netip.ParseAddr(string(name)); err == nil {
			addr = a
		}
	default:
		return netip.AddrPort{}, fmt.Errorf("socks5 bad address type %d", atyp)
	}
	var port [2]byte
	if _, err := io.ReadFull(c, port[:]); err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(addr, binary.BigEndian.Uint16(port[:])), nil
}

// socksUDP is a UDP ASSOCIATE control connection plus its relay endpoint.
type socksUDP struct {
	ctrl  *net.TCPConn
	relay netip.AddrPort
}

// DialSOCKS5UDP performs UDP ASSOCIATE against proxy.
func DialSOCKS5UDP(ctx context.Context, proxy string, timeout time.Duration) (*socksUDP, error) {
	host, _, err := net.SplitHostPort(proxy)
	if err != nil {
		return nil, fmt.Errorf("socks5 proxy address %q: %w", proxy, err)
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", proxy)
	if err != nil {
		return nil, fmt.Errorf("dial socks5 %s: %w", proxy, err)
	}
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		conn.Close()
		return nil, errors.New("socks5 dial did not return TCP")
	}
	if timeout > 0 {
		_ = tcp.SetDeadline(time.Now().Add(timeout))
	}
	if err := socksHandshake(tcp); err != nil {
		tcp.Close()
		return nil, err
	}
	zero := netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
	relay, err := socksRequest(tcp, socksCmdUDPAssoc, "", zero)
	if err != nil {
		tcp.Close()
		return nil, err
	}
	_ = tcp.SetDeadline(time.Time{})
	if !relay.Addr().IsValid() || relay.Addr().IsUnspecified() {
		p, err := netip.ParseAddr(host)
		if err != nil {
			tcp.Close()
			return nil, fmt.Errorf("cannot resolve socks5 relay host %q", host)
		}
		relay = netip.AddrPortFrom(p, relay.Port())
	}
	return &socksUDP{ctrl: tcp, relay: relay}, nil
}

func (s *socksUDP) Close() error { return s.ctrl.Close() }

// WriteDatagram wraps payload in a SOCKS5 UDP request header.
func (s *socksUDP) WriteDatagram(conn *net.UDPConn, domain string, dst netip.AddrPort, payload []byte) error {
	buf := make([]byte, 0, 3+1+1+len(domain)+2+len(payload))
	buf = append(buf, 0x00, 0x00, 0x00)
	switch {
	case domain != "":
		buf = append(buf, socksAtypDomain, byte(len(domain)))
		buf = append(buf, domain...)
	case dst.Addr().Is4():
		buf = append(buf, socksAtypIPv4)
		a := dst.Addr().As4()
		buf = append(buf, a[:]...)
	default:
		buf = append(buf, socksAtypIPv6)
		a := dst.Addr().As16()
		buf = append(buf, a[:]...)
	}
	buf = binary.BigEndian.AppendUint16(buf, uint16(dst.Port()))
	buf = append(buf, payload...)
	_, err := conn.WriteToUDPAddrPort(buf, s.relay)
	return err
}

// ParseDatagram strips the SOCKS5 UDP header and returns the payload.
func ParseDatagram(b []byte) ([]byte, bool) {
	if len(b) < 4 || b[0] != 0 || b[1] != 0 || b[2] != 0 {
		return nil, false
	}
	off := 4
	switch b[3] {
	case socksAtypIPv4:
		off += 4
	case socksAtypIPv6:
		off += 16
	case socksAtypDomain:
		if len(b) < off+1 {
			return nil, false
		}
		off += 1 + int(b[off])
	default:
		return nil, false
	}
	off += 2
	if off > len(b) {
		return nil, false
	}
	return b[off:], true
}

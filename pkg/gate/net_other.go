//go:build !linux

package gate

import (
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// Non-Linux builds support development and tests only: there is no TPROXY, so
// the original destination is the listener address and replies are not spoofed.

func listenTCP(addr string) (net.Listener, error) {
	return net.Listen("tcp", addr)
}

func listenUDP(addr string) (*net.UDPConn, error) {
	a, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	return net.ListenUDP("udp", a)
}

func readUDP(uc *net.UDPConn, buf []byte) (int, netip.AddrPort, netip.AddrPort, error) {
	n, src, err := uc.ReadFromUDPAddrPort(buf)
	if err != nil {
		return 0, netip.AddrPort{}, netip.AddrPort{}, err
	}
	var dst netip.AddrPort
	if p, err := netip.ParseAddrPort(uc.LocalAddr().String()); err == nil {
		dst = p
	}
	return n, src, dst, nil
}

func dialControl(int) func(network, address string, c syscall.RawConn) error {
	return nil
}

func newReplySocket(netip.AddrPort) (*net.UDPConn, error) {
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, fmt.Errorf("reply socket: %w", err)
	}
	return conn, nil
}

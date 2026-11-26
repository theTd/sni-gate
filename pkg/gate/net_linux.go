//go:build linux

package gate

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

const (
	solIP             = 0x0
	ipTransparent     = 0x13
	ipRecvOrigDstAddr = 0x14
	ipOrigDstAddr     = 20
	soMark            = 36
	soReusePort       = 15
)

func transparentControl(_ string, _ string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		if serr = syscall.SetsockoptInt(int(fd), solIP, ipTransparent, 1); serr != nil {
			return
		}
		serr = syscall.SetsockoptInt(int(fd), solIP, ipRecvOrigDstAddr, 1)
	})
	if err != nil {
		return err
	}
	return serr
}

// listenTCP creates the inline TPROXY listener. Accepted connections carry the
// original destination in LocalAddr.
func listenTCP(addr string) (net.Listener, error) {
	lc := net.ListenConfig{Control: func(_ string, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), solIP, ipTransparent, 1)
		}); err != nil {
			return err
		}
		return serr
	}}
	return lc.Listen(context.Background(), "tcp", addr)
}

func listenUDP(addr string) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: transparentControl}
	pc, err := lc.ListenPacket(context.Background(), "udp", addr)
	if err != nil {
		return nil, err
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		pc.Close()
		return nil, fmt.Errorf("udp listener type %T", pc)
	}
	return uc, nil
}

// readUDP returns the sender and original destination of a TPROXY datagram.
func readUDP(uc *net.UDPConn, buf []byte) (int, netip.AddrPort, netip.AddrPort, error) {
	oob := make([]byte, 128)
	n, oobn, _, src, err := uc.ReadMsgUDPAddrPort(buf, oob)
	if err != nil {
		return 0, netip.AddrPort{}, netip.AddrPort{}, err
	}
	var dst netip.AddrPort
	if oobn > 0 {
		msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
		if err == nil {
			for _, m := range msgs {
				if m.Header.Level != solIP || m.Header.Type != ipOrigDstAddr || len(m.Data) < 8 {
					continue
				}
				port := binary.BigEndian.Uint16(m.Data[2:4])
				a := netip.AddrFrom4([4]byte{m.Data[4], m.Data[5], m.Data[6], m.Data[7]})
				dst = netip.AddrPortFrom(a, port)
			}
		}
	}
	if !dst.IsValid() {
		if p, err := netip.ParseAddrPort(uc.LocalAddr().String()); err == nil {
			dst = p
		}
	}
	return n, src, dst, nil
}

// dialControl sets SO_MARK so direct traffic is excluded from TPROXY rules.
func dialControl(mark int) func(network, address string, c syscall.RawConn) error {
	if mark <= 0 {
		return nil
	}
	return func(_ string, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soMark, mark)
		}); err != nil {
			return err
		}
		return serr
	}
}

// newReplySocket binds a transparent UDP socket to the original destination so
// replies to the client appear to come from the address it dialed.
// SO_REUSEADDR + SO_REUSEPORT allow multiple concurrent clients/flows to share
// the same original destination IP:port (e.g. QUIC :443).
func newReplySocket(bind netip.AddrPort) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: func(_ string, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			if serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); serr != nil {
				return
			}
			if serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soReusePort, 1); serr != nil {
				return
			}
			serr = syscall.SetsockoptInt(int(fd), solIP, ipTransparent, 1)
		}); err != nil {
			return err
		}
		return serr
	}}
	pc, err := lc.ListenPacket(context.Background(), "udp4", bind.String())
	if err != nil {
		return nil, err
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		pc.Close()
		return nil, fmt.Errorf("reply socket type %T", pc)
	}
	return uc, nil
}

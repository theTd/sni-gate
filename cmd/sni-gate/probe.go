package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"sni-gate/pkg/gate"
	"sni-gate/pkg/sniff"
)

func runProbe(args []string) error {
	if len(args) == 0 {
		return errors.New("probe requires a subcommand: socks5, udp or quic")
	}
	sub := args[0]
	fs := flag.NewFlagSet("probe "+sub, flag.ContinueOnError)
	proxy := fs.String("proxy", "", "SOCKS5 proxy host:port")
	target := fs.String("target", "", "target host:port")
	sni := fs.String("sni", "", "TLS SNI / destination override")
	timeout := fs.Duration("timeout", 5*time.Second, "probe timeout")
	payload := fs.String("payload", "", "UDP payload (default: probe-quic)")
	version := fs.String("quic-version", "v1", "QUIC version: v1 or v2")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *target == "" {
		return errors.New("--target is required")
	}
	switch sub {
	case "socks5":
		return probeSocks5(*proxy, *target, *sni, *timeout)
	case "udp":
		return probeUDP(*proxy, *target, *sni, *payload, *timeout)
	case "quic":
		return probeQUIC(*target, *sni, *version, *timeout)
	default:
		return fmt.Errorf("unknown probe %q", sub)
	}
}

func probeSocks5(proxy, target, sni string, timeout time.Duration) error {
	if proxy == "" {
		return errors.New("--proxy is required for socks5 probe")
	}
	dst, err := resolveAddr(target)
	if err != nil {
		return err
	}
	domain := sni
	if domain == "" {
		host, _, _ := net.SplitHostPort(target)
		if _, err := netip.ParseAddr(host); err != nil {
			domain = host
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	start := time.Now()
	conn, err := gate.DialSOCKS5(ctx, proxy, domain, dst, timeout)
	if err != nil {
		return err
	}
	conn.Close()
	fmt.Printf("SOCKS5 CONNECT 成功: %s → %s (domain=%q, 耗时 %s)\n", proxy, dst, domain, time.Since(start).Round(time.Millisecond))
	return nil
}

func probeUDP(proxy, target, sni, payload string, timeout time.Duration) error {
	dst, err := resolveAddr(target)
	if err != nil {
		return err
	}
	body := []byte(payload)
	if len(body) == 0 {
		body = []byte("sni-gate-probe")
	}
	if proxy == "" {
		conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(dst))
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(timeout))
		if _, err := conn.Write(body); err != nil {
			return err
		}
		buf := make([]byte, 4096)
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return fmt.Errorf("direct udp: %w", err)
		}
		fmt.Printf("UDP 直连响应: %s 返回 %d 字节（来自 %s）\n", dst, n, from)
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	su, err := gate.DialSOCKS5UDP(ctx, proxy, timeout)
	if err != nil {
		return err
	}
	defer su.Close()
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return err
	}
	defer conn.Close()
	domain := ""
	if sni != "" {
		domain = sni
	}
	if err := su.WriteDatagram(conn, domain, dst, body); err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 65535)
	n, from, err := conn.ReadFromUDPAddrPort(buf)
	if err != nil {
		return fmt.Errorf("socks5 udp: %w", err)
	}
	reply, ok := gate.ParseDatagram(buf[:n])
	if !ok {
		return errors.New("socks5 udp: malformed reply")
	}
	fmt.Printf("SOCKS5 UDP ASSOCIATE 成功: %s → %s，响应 %d 字节（来自 %s）\n", proxy, dst, len(reply), from)
	return nil
}

func probeQUIC(target, sni, version string, timeout time.Duration) error {
	dst, err := resolveAddr(target)
	if err != nil {
		return err
	}
	ver := sniff.QUICv1
	if version == "v2" {
		ver = sniff.QUICv2
	} else if version != "v1" {
		return fmt.Errorf("unknown QUIC version %q", version)
	}
	host := sni
	if host == "" {
		host = dst.Addr().String()
	}
	packet, err := sniff.BuildQUICInitial(host, ver)
	if err != nil {
		return err
	}
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(dst))
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	start := time.Now()
	if _, err := conn.Write(packet); err != nil {
		return err
	}
	buf := make([]byte, 65535)
	n, from, err := conn.ReadFromUDPAddrPort(buf)
	if err != nil {
		return fmt.Errorf("quic probe: %w", err)
	}
	fmt.Printf("QUIC %s Initial 已发送 %d 字节，收到 %d 字节响应（来自 %s，耗时 %s）\n",
		version, len(packet), n, from, time.Since(start).Round(time.Millisecond))
	return nil
}

func resolveAddr(target string) (netip.AddrPort, error) {
	if p, err := netip.ParseAddrPort(target); err == nil {
		return p, nil
	}
	a, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "解析目标 %q 失败: %v\n", target, err)
		return netip.AddrPort{}, err
	}
	return a.AddrPort(), nil
}

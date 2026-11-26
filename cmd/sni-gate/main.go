package main

import (
	"fmt"
	"os"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "sni-gate:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		printUsage()
		return fmt.Errorf("missing command")
	}
	switch args[0] {
	case "serve":
		return runServe(args[1:])
	case "doctor":
		return runDoctor(args[1:])
	case "probe":
		return runProbe(args[1:])
	case "load":
		return runLoad(args[1:])
	case "rules":
		return runRules(args[1:])
	case "help", "-h", "--help":
		printUsage()
		return nil
	default:
		printUsage()
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func printUsage() {
	fmt.Fprint(os.Stderr, `sni-gate - inline non-TLS-terminating SNI approval gate

Usage:
  sni-gate serve  --config /etc/sni-gate/config.yaml
  sni-gate doctor --config /etc/sni-gate/config.yaml [--mihomo]
  sni-gate probe  socks5|udp|quic --proxy 127.0.0.1:7900 --target host:port [--sni name]
  sni-gate load   --host 127.0.0.1 --port 18443 --n 1000 --c 50 [--sni name]
  sni-gate rules  ls|add|rm|sync --api http://127.0.0.1:18080

The web UI is served on the configured listen address (default 127.0.0.1:18080).
`)
}

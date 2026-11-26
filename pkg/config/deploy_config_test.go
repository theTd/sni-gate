package config

import "testing"

// This file pins the *live* production config that ships in deploy/router/.
// It is the last line of defence before a config change reaches the router:
// every assertion below corresponds to a value the running stack depends on,
// so a silent edit in the YAML fails here instead of on the gateway.
func TestDeployConfigParsesDefaultDirectFiles(t *testing.T) {
	cfg, err := Load("../../deploy/router/sni-gate.config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"/etc/dnsmasq.d/apple-domains-direct.conf",
		"/etc/dnsmasq.d/microsoft-domains-direct.conf",
		"/etc/dnsmasq.d/kaspersky-domains-direct.conf",
		"/etc/dnsmasq.d/apple.china.127.0.0.1#6053.conf",
		"/etc/dnsmasq.d/accelerated-domains.china.127.0.0.1#6053.conf",
		"/etc/dnsmasq.d/custom.conf",
	}
	if len(cfg.Gate.DefaultDirectFiles) != len(want) {
		t.Fatalf("got %#v", cfg.Gate.DefaultDirectFiles)
	}
	for i := range want {
		if cfg.Gate.DefaultDirectFiles[i] != want[i] {
			t.Fatalf("[%d] = %q want %q", i, cfg.Gate.DefaultDirectFiles[i], want[i])
		}
	}

	// Phase 4 ships exactly three exits, all pointing at Mihomo's loopback socks
	// listeners (fwmark 0x200 -> table 102 -> :7900/:7901/:7902). A typo here
	// would only surface as an "unknown exit" warning at runtime, long after
	// traffic had already been diverted into the approval queue.
	exits := map[string]string{
		"exit-default": "127.0.0.1:7900",
		"tw-res":       "127.0.0.1:7901",
		"cf-warp":      "127.0.0.1:7902",
	}
	if len(cfg.Gate.Exits) != len(exits) {
		t.Fatalf("exits = %#v", cfg.Gate.Exits)
	}
	for name, addr := range exits {
		if got := cfg.Gate.Exits[name]; got != addr {
			t.Fatalf("exit %q = %q want %q", name, got, addr)
		}
	}

	// Pure-IP flows (no SNI anywhere) bypass the approval queue through the
	// local default-diversion proxy; a typo here would silently re-enable the
	// strict whitelist in production.
	if got := cfg.Gate.IPOnlyAction; got != "socks5://127.0.0.1:7898" {
		t.Fatalf("ip_only_action = %q", got)
	}

	// The sandbox ships *enabled* in production (the config defaults are neutral
	// on purpose): Phase 4 is a sandbox-first deployment, and the UI tab is
	// writable only while this flag is true.
	if !cfg.Sandbox.Enabled {
		t.Fatal("deploy config must ship sandbox enabled")
	}
	if cfg.Sandbox.ScriptPath != "/usr/sbin/sni-gate-fw.sh" ||
		cfg.Sandbox.ConfPath != "/etc/sni-gate/sandbox-cidrs.conf" ||
		cfg.Sandbox.LeasesPath != "/tmp/dhcp.leases" ||
		cfg.Sandbox.Interface != "eth0" {
		t.Fatalf("sandbox defaults = %+v", cfg.Sandbox)
	}

	// The gateway itself (10.0.0.1) and the router's WAN/tailnet peer
	// (100.64.0.1) must never be sandboxed: sni-gate-fw.sh refuses a CIDR
	// containing either of them, and losing one of them locks the operator out
	// of the very UI used to undo the mistake.
	if len(cfg.Sandbox.ProtectedIPs) != 2 {
		t.Fatalf("sandbox protected_ips = %#v", cfg.Sandbox.ProtectedIPs)
	}
	for _, want := range []string{"10.0.0.1", "100.64.0.1"} {
		found := false
		for _, got := range cfg.Sandbox.ProtectedIPs {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("sandbox protected_ips = %#v, missing %q", cfg.Sandbox.ProtectedIPs, want)
		}
	}
}

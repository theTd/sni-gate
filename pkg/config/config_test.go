package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadDefaultsAndDurations(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
listen: 127.0.0.1:19090
mihomo:
  timeout: 2s
gate:
  peek_timeout: 750ms
  exits:
    exit-socks1: 127.0.0.1:7901
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Gate.PeekTimeout != 750*time.Millisecond {
		t.Fatalf("peek_timeout = %v", cfg.Gate.PeekTimeout)
	}
	if cfg.Mihomo.Timeout != 2*time.Second {
		t.Fatalf("mihomo.timeout = %v", cfg.Mihomo.Timeout)
	}
	if cfg.Gate.TCPPeekMax != 16384 || cfg.Gate.QueueMax != 200000 || cfg.Gate.DirectMark != 255 {
		t.Fatalf("defaults not applied: %+v", cfg.Gate)
	}
	if cfg.Gate.Exits["exit-socks1"] != "127.0.0.1:7901" {
		t.Fatalf("exits = %v", cfg.Gate.Exits)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestValidateRejectsBadExitName(t *testing.T) {
	cfg := Default()
	cfg.Gate.Exits = map[string]string{"../escape": "127.0.0.1:7900"}
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "exit name") {
		t.Fatalf("want exit name error, got %v", err)
	}
}

func TestKnownExits(t *testing.T) {
	cfg := Default()
	cfg.Gate.Exits = map[string]string{"exit-b": "127.0.0.1:7901", "exit-a": "127.0.0.1:7900"}
	got := strings.Join(cfg.KnownExits(), ",")
	if got != "exit-a,exit-b,exit-deny,exit-direct" {
		t.Fatalf("KnownExits = %s", got)
	}
}

func TestDefaultDirectFilesTrimmedAndNotStatChecked(t *testing.T) {
	// The '#6053' in a dnsmasq file name is part of the path, not a YAML
	// comment; the entries are trimmed and empty ones dropped. Validate must
	// not stat the files, so this passes on Windows and in tests.
	cfg, err := LoadBytes([]byte(`
gate:
  default_direct_files:
    - "  /etc/dnsmasq.d/apple-domains-direct.conf  "
    - ""
    - /etc/dnsmasq.d/apple.china.127.0.0.1#6053.conf
`))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"/etc/dnsmasq.d/apple-domains-direct.conf",
		"/etc/dnsmasq.d/apple.china.127.0.0.1#6053.conf",
	}
	if len(cfg.Gate.DefaultDirectFiles) != len(want) {
		t.Fatalf("default_direct_files = %#v", cfg.Gate.DefaultDirectFiles)
	}
	for i, p := range want {
		if cfg.Gate.DefaultDirectFiles[i] != p {
			t.Fatalf("default_direct_files[%d] = %q want %q", i, cfg.Gate.DefaultDirectFiles[i], p)
		}
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(Default().Gate.DefaultDirectFiles) != 0 {
		t.Fatal("defaults must leave default_direct_files empty")
	}
}

func TestValidateIPOnlyAction(t *testing.T) {
	exits := map[string]string{"exit-default": "127.0.0.1:7900"}
	cases := []struct {
		action string
		ok     bool
	}{
		{"", true},
		{"   ", true},
		{"exit-direct", true},
		{"exit-deny", true},
		{"exit-default", true},
		{"socks5://127.0.0.1:7898", true},
		{"  socks5://127.0.0.1:7898  ", true},
		{"socks5://[::1]:7898", true},
		{"exit-missing", false},
		{"127.0.0.1:7898", false},
		{"http://127.0.0.1:7898", false},
		{"socks5://127.0.0.1", false},
		{"socks5://127.0.0.1:0", false},
		{"socks5://localhost:7898", false},
	}
	for _, c := range cases {
		err := ValidateIPOnlyAction(c.action, exits)
		if (err == nil) != c.ok {
			t.Fatalf("ValidateIPOnlyAction(%q) = %v, want ok=%v", c.action, err, c.ok)
		}
	}
}

func TestValidateActionSettingLabelsField(t *testing.T) {
	exits := map[string]string{"exit-default": "127.0.0.1:7900"}
	for _, field := range []string{"unmatched_action", "stun_action", "ip_only_action"} {
		if err := ValidateActionSetting(field, "exit-default", exits); err != nil {
			t.Fatalf("%s: %v", field, err)
		}
		err := ValidateActionSetting(field, "exit-nope", exits)
		if err == nil || !strings.Contains(err.Error(), field) {
			t.Fatalf("%s error = %v", field, err)
		}
	}
	// The wrapper keeps reporting the ip_only_action name.
	if err := ValidateIPOnlyAction("exit-nope", exits); err == nil || !strings.Contains(err.Error(), "ip_only_action") {
		t.Fatalf("wrapper error = %v", err)
	}
}

func TestUnmatchedAndSTUNActionLoadTrimmedAndValidate(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
gate:
  exits:
    tokyo-res: 127.0.0.1:7901
  unmatched_action: "  socks5://127.0.0.1:7898  "
  stun_action: "  exit-deny  "
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Gate.UnmatchedAction != "socks5://127.0.0.1:7898" {
		t.Fatalf("unmatched_action = %q", cfg.Gate.UnmatchedAction)
	}
	if cfg.Gate.STUNAction != "exit-deny" {
		t.Fatalf("stun_action = %q", cfg.Gate.STUNAction)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	// Defaults leave both empty: the strict whitelist stays the default.
	def := Default()
	if def.Gate.UnmatchedAction != "" || def.Gate.STUNAction != "" {
		t.Fatalf("defaults = %+v", def.Gate)
	}

	cases := []struct {
		name  string
		field string
		value string
	}{
		{"unmatched unknown exit", "unmatched_action", "exit-unknown"},
		{"unmatched bare host", "unmatched_action", "127.0.0.1:7898"},
		{"stun unknown exit", "stun_action", "tokyo-missing"},
		{"stun bad socks", "stun_action", "socks5://127.0.0.1"},
	}
	for _, c := range cases {
		bad := Default()
		bad.Gate.Exits = map[string]string{"tokyo-res": "127.0.0.1:7901"}
		if c.field == "unmatched_action" {
			bad.Gate.UnmatchedAction = c.value
		} else {
			bad.Gate.STUNAction = c.value
		}
		err := bad.Validate()
		if err == nil || !strings.Contains(err.Error(), c.field) {
			t.Fatalf("%s: want %s error, got %v", c.name, c.field, err)
		}
	}

	// A configured exit is accepted for both knobs.
	ok := Default()
	ok.Gate.Exits = map[string]string{"exit-default": "127.0.0.1:7900", "tokyo-res": "127.0.0.1:7901"}
	ok.Gate.UnmatchedAction = "exit-default"
	ok.Gate.STUNAction = "tokyo-res"
	if err := ok.Validate(); err != nil {
		t.Fatalf("configured exits rejected: %v", err)
	}
}

func TestRuntimeSettingsRoundTrip(t *testing.T) {
	path := RuntimePath(filepath.Join(t.TempDir(), "state.json"))
	if filepath.Base(path) != "runtime.json" {
		t.Fatalf("RuntimePath = %q", path)
	}

	// A missing file is not an error and reports ok=false.
	if _, ok, err := LoadRuntimeSettings(path); ok || err != nil {
		t.Fatalf("missing file: ok=%v err=%v", ok, err)
	}

	yes := true
	ipOnly := "socks5://127.0.0.1:7898"
	unmatched := "exit-deny"
	stun := "exit-default"
	want := RuntimeSettings{
		ForceQUICReject: &yes,
		IPOnlyAction:    &ipOnly,
		UnmatchedAction: &unmatched,
		STUNAction:      &stun,
	}
	if err := SaveRuntimeSettings(path, want); err != nil {
		t.Fatal(err)
	}
	got, ok, err := LoadRuntimeSettings(path)
	if err != nil || !ok {
		t.Fatalf("load: ok=%v err=%v", ok, err)
	}
	if got.ForceQUICReject == nil || *got.ForceQUICReject != true {
		t.Fatalf("force_quic_reject = %v", got.ForceQUICReject)
	}
	if got.IPOnlyAction == nil || *got.IPOnlyAction != ipOnly {
		t.Fatalf("ip_only_action = %v", got.IPOnlyAction)
	}
	if got.UnmatchedAction == nil || *got.UnmatchedAction != unmatched {
		t.Fatalf("unmatched_action = %v", got.UnmatchedAction)
	}
	if got.STUNAction == nil || *got.STUNAction != stun {
		t.Fatalf("stun_action = %v", got.STUNAction)
	}

	// A partial document leaves the absent fields nil, so the loader keeps
	// config.yaml for them.
	if err := SaveRuntimeSettings(path, RuntimeSettings{UnmatchedAction: &unmatched}); err != nil {
		t.Fatal(err)
	}
	partial, ok, err := LoadRuntimeSettings(path)
	if err != nil || !ok {
		t.Fatalf("partial load: ok=%v err=%v", ok, err)
	}
	if partial.ForceQUICReject != nil || partial.IPOnlyAction != nil || partial.STUNAction != nil {
		t.Fatalf("partial settings = %+v", partial)
	}
	if partial.UnmatchedAction == nil || *partial.UnmatchedAction != unmatched {
		t.Fatalf("partial unmatched_action = %v", partial.UnmatchedAction)
	}

	// Corrupted JSON is reported, never silently ignored.
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadRuntimeSettings(path); err == nil {
		t.Fatal("corrupted runtime.json accepted")
	}
}

func TestSandboxDefaults(t *testing.T) {
	def := Default().Sandbox
	if def.Enabled {
		t.Fatal("sandbox must be disabled by default")
	}
	if def.ScriptPath != "/usr/sbin/sni-gate-fw.sh" ||
		def.ConfPath != "/etc/sni-gate/sandbox-cidrs.conf" ||
		def.LeasesPath != "/tmp/dhcp.leases" ||
		def.Interface != "eth0" {
		t.Fatalf("sandbox defaults = %+v", def)
	}
	if len(def.ProtectedIPs) != 1 || def.ProtectedIPs[0] != "10.0.0.1" {
		t.Fatalf("protected_ips = %#v", def.ProtectedIPs)
	}
	if err := Default().Validate(); err != nil {
		t.Fatalf("default config must validate: %v", err)
	}
}

func TestSandboxLoadKeepsDefaultProtectedIPs(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
sandbox:
  enabled: true
  script_path: "  /usr/local/sbin/sni-gate-fw.sh  "
  conf_path: "  /etc/sni-gate/sandbox-cidrs.conf  "
  leases_path: "  /tmp/dhcp.leases  "
  interface: "  eth1  "
`))
	if err != nil {
		t.Fatal(err)
	}
	sb := cfg.Sandbox
	if !sb.Enabled {
		t.Fatal("enabled flag lost")
	}
	if sb.ScriptPath != "/usr/local/sbin/sni-gate-fw.sh" || sb.Interface != "eth1" ||
		sb.ConfPath != "/etc/sni-gate/sandbox-cidrs.conf" || sb.LeasesPath != "/tmp/dhcp.leases" {
		t.Fatalf("trim failed: %+v", sb)
	}
	// The omitted list must keep the gateway guard, not become empty.
	if len(sb.ProtectedIPs) != 1 || sb.ProtectedIPs[0] != "10.0.0.1" {
		t.Fatalf("protected_ips = %#v", sb.ProtectedIPs)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestSandboxLoadExplicitProtectedIPsTrimmed(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
sandbox:
  enabled: true
  protected_ips:
    - "  10.0.0.1  "
    - ""
    - " 10.0.0.9 "
`))
	if err != nil {
		t.Fatal(err)
	}
	got := cfg.Sandbox.ProtectedIPs
	if len(got) != 2 || got[0] != "10.0.0.1" || got[1] != "10.0.0.9" {
		t.Fatalf("protected_ips = %#v", got)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	// An explicitly empty list means "protect nothing" and stays non-nil.
	empty, err := LoadBytes([]byte("sandbox:\n  enabled: true\n  protected_ips: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	if empty.Sandbox.ProtectedIPs == nil || len(empty.Sandbox.ProtectedIPs) != 0 {
		t.Fatalf("explicit empty list = %#v", empty.Sandbox.ProtectedIPs)
	}
	if err := empty.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestSandboxValidateWhenEnabled(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"script_path", func(c *Config) { c.Sandbox.ScriptPath = "   " }, "sandbox.script_path"},
		{"conf_path", func(c *Config) { c.Sandbox.ConfPath = "" }, "sandbox.conf_path"},
		{"interface", func(c *Config) { c.Sandbox.Interface = " " }, "sandbox.interface"},
		{"protected ipv6", func(c *Config) { c.Sandbox.ProtectedIPs[0] = "::1" }, "sandbox.protected_ips"},
		{"protected junk", func(c *Config) { c.Sandbox.ProtectedIPs[0] = "10.0.0" }, "sandbox.protected_ips"},
		{"protected empty", func(c *Config) { c.Sandbox.ProtectedIPs[0] = "" }, "sandbox.protected_ips"},
	}
	for _, c := range cases {
		cfg := Default()
		cfg.Sandbox.Enabled = true
		c.mutate(&cfg)
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: want %q error, got %v", c.name, c.want, err)
		}
	}

	// The same broken values are harmless while the feature is off: an operator
	// can keep a half-written section in config.yaml without blocking startup.
	off := Default()
	off.Sandbox.Enabled = false
	off.Sandbox.ScriptPath = ""
	off.Sandbox.ConfPath = ""
	off.Sandbox.Interface = ""
	off.Sandbox.ProtectedIPs = []string{"nonsense"}
	if err := off.Validate(); err != nil {
		t.Fatalf("disabled sandbox must not validate its fields: %v", err)
	}
}

func TestSandboxEnabledValidConfigPasses(t *testing.T) {
	cfg := Default()
	cfg.Sandbox.Enabled = true
	cfg.Sandbox.ProtectedIPs = []string{"10.0.0.1", "10.0.0.254"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid sandbox section rejected: %v", err)
	}
}

func TestIPOnlyActionLoadsTrimmedAndValidates(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
gate:
  ip_only_action: "  socks5://127.0.0.1:7898  "
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Gate.IPOnlyAction != "socks5://127.0.0.1:7898" {
		t.Fatalf("ip_only_action = %q", cfg.Gate.IPOnlyAction)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	bad := Default()
	bad.Gate.IPOnlyAction = "exit-unknown"
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "ip_only_action") {
		t.Fatalf("invalid ip_only_action not rejected: %v", err)
	}
}

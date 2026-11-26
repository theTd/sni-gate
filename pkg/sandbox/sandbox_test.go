package sandbox

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"os/exec"
	"strings"
	"testing"

	"sni-gate/pkg/config"
)

func addr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("bad test address %q: %v", s, err)
	}
	return a
}

// gateway is the default protected address used across the tests.
func gateway(t *testing.T) []netip.Addr { return []netip.Addr{addr(t, "10.0.0.1")} }

func notExist(path string) error {
	return &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
}

func TestValidateCIDR(t *testing.T) {
	prot := gateway(t)
	cases := []struct {
		name  string
		raw   string
		want  string
		ok    bool
		match string // expected error fragment when !ok
	}{
		{name: "bare ip", raw: "10.0.1.11", want: "10.0.1.11/32", ok: true},
		{name: "masked subnet", raw: "10.0.1.5/24", want: "10.0.1.0/24", ok: true},
		{name: "exact subnet", raw: "10.0.1.0/24", want: "10.0.1.0/24", ok: true},
		{name: "172.16 range", raw: "172.16.9.0/24", want: "172.16.9.0/24", ok: true},
		{name: "192.168 host", raw: "192.168.1.20", want: "192.168.1.20/32", ok: true},
		{name: "protected-adjacent /32", raw: "10.0.0.50/32", want: "10.0.0.50/32", ok: true},
		{name: "/16 allowed", raw: "10.1.0.0/16", want: "10.1.0.0/16", ok: true},
		{name: "tailscale bare ip", raw: "100.64.1.10", want: "100.64.1.10/32", ok: true},
		{name: "tailscale /32", raw: "100.64.1.10/32", want: "100.64.1.10/32", ok: true},
		{name: "tailscale /16", raw: "100.66.0.0/16", want: "100.66.0.0/16", ok: true},
		{name: "tailscale /10 rejected", raw: "100.64.0.0/10", match: "16..32"},
		{name: "below cgnat rejected", raw: "100.63.0.1/32", match: "不是内网或 Tailscale"},
		{name: "above cgnat rejected", raw: "100.128.0.1/32", match: "不是内网或 Tailscale"},
		{name: "/15 rejected", raw: "10.0.0.0/15", match: "16..32"},
		{name: "0.0.0.0/0 rejected", raw: "0.0.0.0/0", match: "16..32"},
		{name: "/8 rejected", raw: "10.0.0.0/8", match: "16..32"},
		{name: "public ip", raw: "203.0.113.7", match: "不是内网或 Tailscale"},
		{name: "public cidr", raw: "8.8.8.0/24", match: "不是内网或 Tailscale"},
		{name: "covers gateway", raw: "10.0.0.0/24", match: "covers protected address 10.0.0.1"},
		{name: "gateway itself", raw: "10.0.0.1", match: "covers protected address"},
		{name: "ipv6", raw: "fd00::1", match: "IPv4"},
		{name: "ipv6 cidr", raw: "fd00::/64", match: "IPv4"},
		{name: "4-in-6", raw: "::ffff:10.0.1.1/120", match: "IPv4"},
		{name: "empty", raw: "", match: "不能为空"},
		{name: "leading space", raw: " 10.0.1.1/32", match: "空白或控制字符"},
		{name: "inner space", raw: "10.0.1.1 /32", match: "空白或控制字符"},
		{name: "tab", raw: "10.0.1.1/32\t", match: "空白或控制字符"},
		{name: "newline", raw: "10.0.1.1/32\n", match: "空白或控制字符"},
		{name: "fullwidth digits", raw: "１０.０.１.１/32", match: "空白或控制字符"},
		{name: "garbage", raw: "10.0.1", match: "不是合法的 IPv4"},
		{name: "prefix too long", raw: "10.0.1.0/33", match: "不是合法"},
		{name: "leading zero", raw: "010.0.1.1", match: "不是合法"},
		{name: "shell metacharacters", raw: "10.0.1.1/32;reboot", match: "不是合法"},
	}
	for _, c := range cases {
		p, err := ValidateCIDR(c.raw, prot)
		if c.ok {
			if err != nil {
				t.Fatalf("%s: unexpected error %v", c.name, err)
			}
			if p.String() != c.want {
				t.Fatalf("%s: got %s want %s", c.name, p, c.want)
			}
			continue
		}
		if err == nil {
			t.Fatalf("%s: %q accepted (got %s)", c.name, c.raw, p)
		}
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: error is not ErrInvalid: %v", c.name, err)
		}
		if !strings.Contains(err.Error(), c.match) {
			t.Fatalf("%s: error %q does not mention %q", c.name, err, c.match)
		}
	}
}

func TestValidateCIDRWithoutProtected(t *testing.T) {
	// An explicitly empty protected list means nothing is off limits.
	p, err := ValidateCIDR("10.0.0.0/24", nil)
	if err != nil {
		t.Fatalf("no protected list: %v", err)
	}
	if p.String() != "10.0.0.0/24" {
		t.Fatalf("got %s", p)
	}
}

func TestValidateCIDRProtectedTailscale(t *testing.T) {
	prot := []netip.Addr{addr(t, "10.0.0.1"), addr(t, "100.64.0.1")}
	if p, err := ValidateCIDR("100.64.1.10", prot); err != nil || p.String() != "100.64.1.10/32" {
		t.Fatalf("other tailscale ip = %v, %v", p, err)
	}
	if p, err := ValidateCIDR("100.66.0.0/16", prot); err != nil || p.String() != "100.66.0.0/16" {
		t.Fatalf("other tailscale /16 = %v, %v", p, err)
	}
	for _, raw := range []string{"100.64.0.1/32", "100.64.0.1", "100.64.0.0/16"} {
		_, err := ValidateCIDR(raw, prot)
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "covers protected address 100.64.0.1") {
			t.Fatalf("ValidateCIDR(%q) = %v, want protected 100.64.0.1 error", raw, err)
		}
	}
	if _, err := ValidateCIDR("100.64.0.0/10", prot); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "16..32") {
		t.Fatalf("ValidateCIDR(100.64.0.0/10) = %v, want prefix length error", err)
	}
}

func TestValidateMAC(t *testing.T) {
	cases := []struct {
		raw   string
		want  string
		ok    bool
		match string
	}{
		{raw: "", want: "", ok: true},
		{raw: "   ", want: "", ok: true},
		{raw: "aa:bb:cc:dd:ee:ff", want: "aa:bb:cc:dd:ee:ff", ok: true},
		{raw: "AA:BB:CC:DD:EE:FF", want: "aa:bb:cc:dd:ee:ff", ok: true},
		{raw: "AA-BB-CC-DD-EE-FF", want: "aa:bb:cc:dd:ee:ff", ok: true},
		{raw: " aabb.ccdd.eeff ", want: "aa:bb:cc:dd:ee:ff", ok: true},
		{raw: "aa:bb:cc:dd:ee", match: "不是合法"},
		{raw: "aa:bb:cc:dd:ee:ff:00:11", match: "6 字节"},
		{raw: "not-a-mac", match: "不是合法"},
		{raw: "aa:bb:cc:dd:ee:ff;rm -rf /", match: "不是合法"},
	}
	for _, c := range cases {
		got, err := ValidateMAC(c.raw)
		if c.ok {
			if err != nil {
				t.Fatalf("%q: unexpected error %v", c.raw, err)
			}
			if got != c.want {
				t.Fatalf("%q: got %q want %q", c.raw, got, c.want)
			}
			continue
		}
		if err == nil || !errors.Is(err, ErrInvalid) {
			t.Fatalf("%q: want ErrInvalid, got %v", c.raw, err)
		}
		if !strings.Contains(err.Error(), c.match) {
			t.Fatalf("%q: error %q does not mention %q", c.raw, err, c.match)
		}
	}
}

func TestParseConf(t *testing.T) {
	got := ParseConf(strings.NewReader(`
# 沙箱名单
10.0.1.0/24
10.0.1.11/32 aa:bb:cc:dd:ee:ff
10.0.1.12/32 AA-BB-CC-DD-EE-12   # 行尾注释
  10.0.1.5/24
  10.0.1.5/24
garbage line
10.0.2.0/33
10.0.2.3/32 zz:zz:zz:zz:zz:zz
`))
	want := []struct {
		cidr string
		mac  string
		sub  bool
	}{
		{cidr: "10.0.1.0/24", sub: true},
		{cidr: "10.0.1.11/32", mac: "aa:bb:cc:dd:ee:ff"},
		{cidr: "10.0.1.12/32", mac: "aa:bb:cc:dd:ee:12"},
		{cidr: "10.0.2.3/32"},
	}
	if len(got) != len(want) {
		t.Fatalf("ParseConf = %+v (want %d entries)", got, len(want))
	}
	for i, w := range want {
		if got[i].CIDR != w.cidr || got[i].MAC != w.mac || got[i].IsSubnet != w.sub {
			t.Fatalf("entry %d = %+v want %+v", i, got[i], w)
		}
		if got[i].IPv6MACs == nil {
			t.Fatalf("entry %d has nil IPv6MACs", i)
		}
	}
}

func TestParseConfEmpty(t *testing.T) {
	if got := ParseConf(nil); got == nil || len(got) != 0 {
		t.Fatalf("nil reader = %#v", got)
	}
	if got := ParseConf(strings.NewReader("\n# only comments\n\n")); len(got) != 0 {
		t.Fatalf("comments only = %#v", got)
	}
}

func TestParseLeases(t *testing.T) {
	got := ParseLeases(strings.NewReader(`
1790000000 aa:bb:cc:dd:ee:11 10.0.1.11 pc *
1790000000 AA:BB:CC:DD:EE:12 10.0.1.12 nas 01:aa:bb:cc:dd:ee:12
1790000000 aa:bb:cc:dd:ee:13 10.0.0.1 gateway *
1790000000 aa:bb:cc:dd:ee:14 8.8.8.8 vps *
1790000000 aa:bb:cc:dd:ee:15 fd00::15 v6 *
1790000000 zz:bb:cc:dd:ee:16 10.0.1.16 badmac *
short line
`))
	// A non-* hostname is kept, "gateway" on a protected IP is still parsed (the
	// snapshot filters protected hosts, not the parser), public IPs, IPv6 and
	// malformed MACs are dropped.
	if len(got) != 3 {
		t.Fatalf("ParseLeases kept %d leases: %+v", len(got), got)
	}
	if got[0].IP != "10.0.1.11" || got[0].MAC != "aa:bb:cc:dd:ee:11" || got[0].Hostname != "pc" {
		t.Fatalf("lease 0 = %+v", got[0])
	}
	if got[1].IP != "10.0.1.12" || got[1].MAC != "aa:bb:cc:dd:ee:12" || got[1].Hostname != "nas" {
		t.Fatalf("lease 1 = %+v", got[1])
	}
	if got[2].IP != "10.0.0.1" || got[2].MAC != "aa:bb:cc:dd:ee:13" {
		t.Fatalf("lease 2 = %+v", got[2])
	}

	// "*" (dnsmasq's "no hostname") renders as the empty string.
	star := ParseLeases(strings.NewReader("1790000000 aa:bb:cc:dd:ee:21 10.0.1.21 * *\n"))
	if len(star) != 1 || star[0].Hostname != "" {
		t.Fatalf("star hostname = %+v", star)
	}
}

func TestParseNeigh(t *testing.T) {
	got := ParseNeigh(strings.NewReader(`
10.0.1.11 dev eth0 lladdr AA:BB:CC:DD:EE:11 REACHABLE
10.0.1.12 dev eth0 lladdr aa:bb:cc:dd:ee:12 STALE
10.0.1.13 dev eth0 lladdr aa:bb:cc:dd:ee:13 FAILED
10.0.1.14 dev eth0 lladdr aa:bb:cc:dd:ee:14 INCOMPLETE
10.0.1.15 dev eth0 lladdr aa:bb:cc:dd:ee:15 REACHABLE router
10.0.1.16 dev eth0  FAILED
fe80::1 dev eth0 lladdr aa:bb:cc:dd:ee:99 REACHABLE
8.8.8.8 dev eth0 lladdr aa:bb:cc:dd:ee:88 REACHABLE
`))
	if len(got) != 3 {
		t.Fatalf("ParseNeigh kept %d: %+v", len(got), got)
	}
	want := []Neigh{
		{IP: "10.0.1.11", MAC: "aa:bb:cc:dd:ee:11", State: "REACHABLE"},
		{IP: "10.0.1.12", MAC: "aa:bb:cc:dd:ee:12", State: "STALE"},
		{IP: "10.0.1.15", MAC: "aa:bb:cc:dd:ee:15", State: "REACHABLE"},
	}
	for i, w := range want {
		if got[i] != w {
			t.Fatalf("neigh %d = %+v want %+v", i, got[i], w)
		}
	}
}

// newTestManager builds a manager with in-memory readers and no real commands.
func newTestManager(t *testing.T, conf, leases, neigh string) *Manager {
	t.Helper()
	cfg := config.Default().Sandbox
	cfg.Enabled = true
	cfg.ConfPath = "/etc/sni-gate/sandbox-cidrs.conf"
	cfg.LeasesPath = "/tmp/dhcp.leases"
	cfg.Interface = "eth0"
	m := New(cfg)
	m.SetReaders(
		func(path string) ([]byte, error) {
			switch path {
			case cfg.ConfPath:
				if conf == "" {
					return nil, notExist(cfg.ConfPath)
				}
				return []byte(conf), nil
			case cfg.LeasesPath:
				if leases == "" {
					return nil, notExist(cfg.LeasesPath)
				}
				return []byte(leases), nil
			}
			return nil, notExist(path)
		},
		func(context.Context) ([]byte, error) { return []byte(neigh), nil },
	)
	m.SetTailscaleReader(func(context.Context) ([]byte, error) { return nil, nil })
	return m
}

func TestSnapshotMergesNeighAndLeases(t *testing.T) {
	m := newTestManager(t, `
10.0.1.0/24
10.0.1.11/32 aa:bb:cc:dd:ee:ff
10.0.0.0/24
`, `
1790000000 11:22:33:44:55:66 10.0.1.12 nas *
1790000000 aa:bb:cc:dd:ee:99 10.0.1.21 phone *
1790000000 aa:bb:cc:dd:ee:01 10.0.0.1 gateway *
`, `
10.0.1.11 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
10.0.1.12 dev eth0 lladdr 11:22:33:44:55:66 STALE
10.0.0.1 dev eth0 lladdr 00:11:22:33:44:55 REACHABLE
10.0.2.5 dev eth0 lladdr aa:bb:cc:dd:ee:77 REACHABLE
`)

	snap, err := m.Snapshot(context.Background(), "10.0.1.12")
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Enabled {
		t.Fatal("snapshot must report enabled")
	}
	if snap.CallerIP != "10.0.1.12" {
		t.Fatalf("caller = %q", snap.CallerIP)
	}
	if len(snap.ProtectedIPs) != 1 || snap.ProtectedIPs[0] != "10.0.0.1" {
		t.Fatalf("protected = %#v", snap.ProtectedIPs)
	}

	// Devices: protected 10.0.0.1 dropped, sorted by address, lease merged into
	// the live neighbour entry, DHCP-only host listed with state DHCP.
	if len(snap.Devices) != 4 {
		t.Fatalf("devices = %+v", snap.Devices)
	}
	want := []Device{
		{IP: "10.0.1.11", MAC: "aa:bb:cc:dd:ee:ff", State: "REACHABLE", Interface: "eth0", InSandbox: true, MatchedCIDR: "10.0.1.11/32"},
		{IP: "10.0.1.12", MAC: "11:22:33:44:55:66", Hostname: "nas", State: "STALE", Interface: "eth0", InSandbox: true, MatchedCIDR: "10.0.1.0/24", IsCaller: true},
		{IP: "10.0.1.21", MAC: "aa:bb:cc:dd:ee:99", Hostname: "phone", State: "DHCP", Interface: "eth0", InSandbox: true, MatchedCIDR: "10.0.1.0/24"},
		{IP: "10.0.2.5", MAC: "aa:bb:cc:dd:ee:77", State: "REACHABLE", Interface: "eth0"},
	}
	for i, w := range want {
		if snap.Devices[i] != w {
			t.Fatalf("device %d = %+v want %+v", i, snap.Devices[i], w)
		}
	}

	// Entries: /24 collects every matching device MAC, the /32 keeps its
	// configured MAC (identical here), and the protected range has none.
	byCIDR := map[string]Entry{}
	for _, e := range snap.Entries {
		byCIDR[e.CIDR] = e
	}
	if len(byCIDR) != 3 {
		t.Fatalf("entries = %+v", snap.Entries)
	}
	sub := byCIDR["10.0.1.0/24"]
	if !sub.IsSubnet || sub.MatchedDevices != 3 {
		t.Fatalf("subnet entry = %+v", sub)
	}
	wantMACs := []string{"11:22:33:44:55:66", "aa:bb:cc:dd:ee:99", "aa:bb:cc:dd:ee:ff"}
	if strings.Join(sub.IPv6MACs, ",") != strings.Join(wantMACs, ",") {
		t.Fatalf("subnet MACs = %v want %v", sub.IPv6MACs, wantMACs)
	}
	single := byCIDR["10.0.1.11/32"]
	if single.IsSubnet || single.MatchedDevices != 1 || len(single.IPv6MACs) != 1 || single.IPv6MACs[0] != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("/32 entry = %+v", single)
	}
	protEntry := byCIDR["10.0.0.0/24"]
	if protEntry.MatchedDevices != 0 || len(protEntry.IPv6MACs) != 0 {
		t.Fatalf("protected entry = %+v", protEntry)
	}
}

func TestSnapshotMostSpecificPrefixWins(t *testing.T) {
	m := newTestManager(t, "10.0.0.0/16\n10.0.1.0/24\n", "", `
10.0.1.11 dev eth0 lladdr aa:bb:cc:dd:ee:11 REACHABLE
10.0.2.11 dev eth0 lladdr aa:bb:cc:dd:ee:12 REACHABLE
`)
	snap, err := m.Snapshot(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if snap.Devices[0].MatchedCIDR != "10.0.1.0/24" {
		t.Fatalf("most specific prefix not chosen: %+v", snap.Devices[0])
	}
	if snap.Devices[1].MatchedCIDR != "10.0.0.0/16" {
		t.Fatalf("fallback prefix not chosen: %+v", snap.Devices[1])
	}
}

func TestSnapshotMissingFiles(t *testing.T) {
	m := newTestManager(t, "", "", "")
	snap, err := m.Snapshot(context.Background(), "")
	if err != nil {
		t.Fatalf("missing files must not be an error: %v", err)
	}
	if snap.Entries == nil || len(snap.Entries) != 0 {
		t.Fatalf("entries = %#v", snap.Entries)
	}
	if snap.Devices == nil || len(snap.Devices) != 0 {
		t.Fatalf("devices = %#v", snap.Devices)
	}
}

func TestSnapshotReadFailureIsFatal(t *testing.T) {
	cfg := config.Default().Sandbox
	cfg.Enabled = true
	cfg.ConfPath = "/etc/sni-gate/sandbox-cidrs.conf"
	m := New(cfg)
	m.SetReaders(
		func(string) ([]byte, error) { return nil, errors.New("EACCES") },
		func(context.Context) ([]byte, error) { return nil, nil },
	)
	if _, err := m.Snapshot(context.Background(), ""); err == nil {
		t.Fatal("an unreadable conf must be reported, not hidden")
	}
}

// stubRunner records argv and emulates the script's own file mutation, so the
// snapshot returned after a mutation reflects what the script would have done.
type stubRunner struct {
	calls []call
	conf  string
	out   []byte
	err   error
}

type call struct {
	name string
	args []string
}

func (s *stubRunner) run(_ context.Context, name string, args ...string) ([]byte, error) {
	s.calls = append(s.calls, call{name: name, args: append([]string(nil), args...)})
	if s.err != nil {
		return s.out, s.err
	}
	switch args[0] {
	case "add-cidr":
		if !strings.Contains(s.conf, args[1]+"\n") && !strings.Contains(s.conf, args[1]+" ") {
			line := args[1]
			if len(args) > 2 {
				line += " " + args[2]
			}
			s.conf += line + "\n"
		}
	case "del-cidr":
		var kept []string
		for _, line := range strings.Split(s.conf, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.Fields(line)[0] == args[1] {
				continue
			}
			kept = append(kept, line)
		}
		s.conf = ""
		if len(kept) > 0 {
			s.conf = strings.Join(kept, "\n") + "\n"
		}
	}
	return s.out, nil
}

func TestAddDeleteApplyArgv(t *testing.T) {
	cfg := config.Default().Sandbox
	cfg.Enabled = true
	cfg.ConfPath = "/conf"
	cfg.ScriptPath = "/usr/sbin/sni-gate-fw.sh"
	stub := &stubRunner{conf: "10.0.2.0/24\n", out: []byte("  sni-gate-fw.sh: apply 完成 \n")}
	m := New(cfg)
	m.SetRunner(stub.run)
	m.SetReaders(
		func(string) ([]byte, error) { return []byte(stub.conf), nil },
		func(context.Context) ([]byte, error) { return nil, nil },
	)
	m.SetTailscaleReader(func(context.Context) ([]byte, error) { return nil, nil })

	// A bare IP is canonicalised to /32; the MAC is normalised to lowercase.
	snap, err := m.Add(context.Background(), "10.0.1.11", "AA:BB:CC:DD:EE:FF", "10.0.1.11")
	if err != nil {
		t.Fatal(err)
	}
	if len(stub.calls) != 1 {
		t.Fatalf("calls = %+v", stub.calls)
	}
	got := stub.calls[0]
	if got.name != "/usr/sbin/sni-gate-fw.sh" {
		t.Fatalf("script = %q", got.name)
	}
	wantArgs := []string{"add-cidr", "10.0.1.11/32", "aa:bb:cc:dd:ee:ff"}
	if strings.Join(got.args, " ") != strings.Join(wantArgs, " ") {
		t.Fatalf("args = %v want %v", got.args, wantArgs)
	}
	if snap.Output != "sni-gate-fw.sh: apply 完成" {
		t.Fatalf("output = %q", snap.Output)
	}
	if len(snap.Entries) != 2 {
		t.Fatalf("snapshot did not refresh from the script's write: %+v", snap.Entries)
	}

	// No MAC given: only two args, and a non-canonical subnet is masked first.
	stub.calls = nil
	if _, err := m.Add(context.Background(), "10.0.1.5/24", "", ""); err != nil {
		t.Fatal(err)
	}
	if got := stub.calls[0].args; len(got) != 2 || got[1] != "10.0.1.0/24" {
		t.Fatalf("subnet add args = %v", got)
	}

	// Protected ranges are refused before the script ever runs.
	stub.calls = nil
	if _, err := m.Add(context.Background(), "10.0.0.0/24", "", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("protected add = %v", err)
	}
	if len(stub.calls) != 0 {
		t.Fatalf("script ran for a rejected input: %+v", stub.calls)
	}

	// Delete canonicalises a non-canonical CIDR and allows protected ranges.
	stub.calls = nil
	if _, err := m.Delete(context.Background(), "10.0.2.7/24", ""); err != nil {
		t.Fatal(err)
	}
	if got := stub.calls[0].args; len(got) != 2 || got[0] != "del-cidr" || got[1] != "10.0.2.0/24" {
		t.Fatalf("delete args = %v", got)
	}
	stub.calls = nil
	if _, err := m.Delete(context.Background(), "10.0.0.1/32", ""); err != nil {
		t.Fatalf("protected delete must be allowed: %v", err)
	}
	if got := stub.calls[0].args; got[1] != "10.0.0.1/32" {
		t.Fatalf("delete args = %v", got)
	}

	// Apply is a single-argument command.
	stub.calls = nil
	if _, err := m.Apply(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if got := stub.calls[0].args; len(got) != 1 || got[0] != "apply" {
		t.Fatalf("apply args = %v", got)
	}

	// Bad input never reaches the script.
	for _, bad := range []string{"10.0.1.1/15", "8.8.8.0/24", "10.0.1.1; reboot", ""} {
		stub.calls = nil
		if _, err := m.Add(context.Background(), bad, "", ""); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Add(%q) = %v, want ErrInvalid", bad, err)
		}
		if len(stub.calls) != 0 {
			t.Fatalf("script ran for %q", bad)
		}
	}
	stub.calls = nil
	if _, err := m.Add(context.Background(), "10.0.1.11/32", "aa:bb:cc:dd", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad MAC must be rejected: %v", err)
	}
	if len(stub.calls) != 0 {
		t.Fatalf("script ran for a bad MAC")
	}
}

func TestMutationReportsScriptFailure(t *testing.T) {
	cfg := config.Default().Sandbox
	cfg.Enabled = true
	cfg.ConfPath = "/conf"
	cfg.ScriptPath = "/usr/sbin/sni-gate-fw.sh"
	stub := &stubRunner{out: []byte("line1\nip6tables: not found\n"), err: errors.New("exit status 1")}
	m := New(cfg)
	m.SetRunner(stub.run)
	_, err := m.Add(context.Background(), "10.0.1.11/32", "", "")
	if err == nil {
		t.Fatal("script failure swallowed")
	}
	if errors.Is(err, ErrInvalid) {
		t.Fatalf("script failure must not look like bad input: %v", err)
	}
	if !strings.Contains(err.Error(), "add-cidr") || !strings.Contains(err.Error(), "ip6tables: not found") {
		t.Fatalf("error lacks context: %v", err)
	}
}

func TestScriptPathRequired(t *testing.T) {
	cfg := config.Default().Sandbox
	cfg.Enabled = true
	cfg.ScriptPath = "   "
	m := New(cfg)
	m.SetRunner(func(context.Context, string, ...string) ([]byte, error) { return nil, nil })
	if _, err := m.Apply(context.Background(), ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty script path = %v", err)
	}
}

func TestCount(t *testing.T) {
	cfg := config.Default().Sandbox
	cfg.Enabled = true
	m := New(cfg)
	m.SetReaders(func(string) ([]byte, error) { return []byte("10.0.1.0/24\n10.0.1.11/32\n"), nil }, nil)
	if got := m.Count(); got != 2 {
		t.Fatalf("Count = %d", got)
	}

	missing := New(cfg)
	missing.SetReaders(func(string) ([]byte, error) { return nil, errors.New("no such file") }, nil)
	if got := missing.Count(); got != 0 {
		t.Fatalf("Count on missing file = %d", got)
	}

	off := config.Default().Sandbox // Enabled: false
	offM := New(off)
	offM.SetReaders(func(string) ([]byte, error) { return []byte("10.0.1.0/24\n"), nil }, nil)
	if got := offM.Count(); got != 0 {
		t.Fatalf("Count while disabled = %d", got)
	}
}

func TestDefaultRunnerIsNotAShell(t *testing.T) {
	// The default runner execs the program directly with an argv slice. `echo`
	// is the classic witness: a shell would interpret the metacharacters, a
	// direct exec passes them through verbatim.
	cfg := config.Default().Sandbox
	cfg.Enabled = true
	m := New(cfg)
	out, err := m.runCmd(context.Background(), "echo", "hello;whoami")
	if err != nil {
		// Windows has no echo.exe: a direct exec fails instead of silently
		// falling back to cmd.exe's builtin, which is the same proof.
		if errors.Is(err, exec.ErrNotFound) || strings.Contains(err.Error(), "executable file not found") {
			return
		}
		t.Fatalf("unexpected exec error: %v", err)
	}
	if strings.TrimSpace(string(out)) != "hello;whoami" {
		t.Fatalf("argument was interpreted by a shell: %q", out)
	}
}

func TestTrimOutputAndTail(t *testing.T) {
	long := strings.Repeat("x", 2100)
	if got := trimOutput([]byte("  " + long + "  ")); len([]rune(got)) != 2001 {
		t.Fatalf("trimOutput len = %d", len([]rune(got)))
	}
	if got := tailLines([]byte("a\nb\nc\nd\n"), 2); got != "c | d" {
		t.Fatalf("tailLines = %q", got)
	}
	if got := tailLines(nil, 2); got != "" {
		t.Fatalf("tailLines(nil) = %q", got)
	}
	if got := trimOutput([]byte("\n\n")); got != "" {
		t.Fatalf("trimOutput blank = %q", got)
	}
}

func TestNeighReaderAsksForTheConfiguredInterface(t *testing.T) {
	cfg := config.Default().Sandbox
	cfg.Enabled = true
	cfg.Interface = "eth9"
	var argv string
	m := New(cfg)
	m.SetRunner(func(_ context.Context, name string, args ...string) ([]byte, error) {
		argv = strings.Join(append([]string{name}, args...), " ")
		return []byte("10.0.1.11 dev eth9 lladdr aa:bb:cc:dd:ee:11 REACHABLE"), nil
	})
	m.SetReaders(nil, func(ctx context.Context) ([]byte, error) {
		return m.runCmd(ctx, "ip", "neigh", "show", "dev", cfg.Interface)
	})
	m.SetTailscaleReader(func(context.Context) ([]byte, error) { return nil, nil })
	snap, err := m.Snapshot(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if argv != "ip neigh show dev eth9" {
		t.Fatalf("neigh argv = %q", argv)
	}
	if len(snap.Devices) != 1 || snap.Devices[0].IP != "10.0.1.11" {
		t.Fatalf("devices = %+v", snap.Devices)
	}
}

func TestSnapshotMergesTailscalePeersAndEntries(t *testing.T) {
	cfg := config.Default().Sandbox
	cfg.Enabled = true
	cfg.ConfPath = "/etc/sni-gate/sandbox-cidrs.conf"
	cfg.LeasesPath = "/tmp/dhcp.leases"
	cfg.Interface = "eth0"
	cfg.ProtectedIPs = []string{"10.0.0.1", "100.64.0.1"}

	conf := strings.Join([]string{
		"10.0.1.11/32 aa:bb:cc:dd:ee:11",
		"100.64.1.10/32",
		"100.75.0.0/16",
	}, "\n") + "\n"
	neigh := "10.0.1.11 dev eth0 lladdr aa:bb:cc:dd:ee:11 REACHABLE\n"
	tsJSON := `{
		"Self": {
			"HostName": "gateway",
			"DNSName": "gateway.tailnet.ts.net.",
			"TailscaleIPs": ["100.64.0.1", "fd7a:115c:a1e0::1"],
			"Online": true
		},
		"Peer": {
			"nodekey:online": {
				"HostName": "macbook",
				"DNSName": "macbook.tailnet.ts.net.",
				"TailscaleIPs": ["fd7a:115c:a1e0::2", "100.64.1.10"],
				"Online": true
			},
			"nodekey:offline-dns-fallback": {
				"HostName": "",
				"DNSName": "ipad-pro.tailnet.ts.net.",
				"TailscaleIPs": ["100.75.1.9"],
				"Online": false
			},
			"nodekey:protected": {
				"HostName": "router-dup",
				"DNSName": "router-dup.tailnet.ts.net.",
				"TailscaleIPs": ["100.64.0.1"],
				"Online": true
			},
			"nodekey:v6only": {
				"HostName": "v6only",
				"DNSName": "v6only.tailnet.ts.net.",
				"TailscaleIPs": ["fd7a:115c:a1e0::9"],
				"Online": true
			},
			"nodekey:outside": {
				"HostName": "phone-ts",
				"DNSName": "phone-ts.tailnet.ts.net.",
				"TailscaleIPs": ["100.88.0.12"],
				"Online": true
			}
		}
	}`

	m := New(cfg)
	m.SetReaders(
		func(path string) ([]byte, error) {
			if path == cfg.ConfPath {
				return []byte(conf), nil
			}
			return nil, notExist(path)
		},
		func(context.Context) ([]byte, error) { return []byte(neigh), nil },
	)
	m.SetTailscaleReader(func(context.Context) ([]byte, error) { return []byte(tsJSON), nil })

	snap, err := m.Snapshot(context.Background(), "100.64.1.10")
	if err != nil {
		t.Fatal(err)
	}

	// Entries: Tailscale entries must have IsTailscale == true, LAN entry false.
	byCIDR := map[string]Entry{}
	for _, e := range snap.Entries {
		byCIDR[e.CIDR] = e
	}
	if e := byCIDR["10.0.1.11/32"]; e.IsTailscale || e.MatchedDevices != 1 {
		t.Fatalf("LAN entry = %+v", e)
	}
	if e := byCIDR["100.64.1.10/32"]; !e.IsTailscale || e.IsSubnet || e.MatchedDevices != 1 || len(e.IPv6MACs) != 0 {
		t.Fatalf("Tailscale /32 entry = %+v", e)
	}
	if e := byCIDR["100.75.0.0/16"]; !e.IsTailscale || !e.IsSubnet || e.MatchedDevices != 1 || len(e.IPv6MACs) != 0 {
		t.Fatalf("Tailscale /16 entry = %+v", e)
	}

	// Devices: 1 LAN + 3 Tailscale peers (protected & v6-only excluded), sorted by IP.
	want := []Device{
		{IP: "10.0.1.11", MAC: "aa:bb:cc:dd:ee:11", State: "REACHABLE", Interface: "eth0", InSandbox: true, MatchedCIDR: "10.0.1.11/32"},
		{IP: "100.64.1.10", MAC: "", Hostname: "macbook", State: "TAILSCALE", Interface: "tailscale0", InSandbox: true, MatchedCIDR: "100.64.1.10/32", IsCaller: true},
		{IP: "100.75.1.9", MAC: "", Hostname: "ipad-pro", State: "TAILSCALE (离线)", Interface: "tailscale0", InSandbox: true, MatchedCIDR: "100.75.0.0/16"},
		{IP: "100.88.0.12", MAC: "", Hostname: "phone-ts", State: "TAILSCALE", Interface: "tailscale0"},
	}
	if len(snap.Devices) != len(want) {
		t.Fatalf("devices = %+v (want %d)", snap.Devices, len(want))
	}
	for i, w := range want {
		if snap.Devices[i] != w {
			t.Fatalf("device %d = %+v want %+v", i, snap.Devices[i], w)
		}
	}
}

func TestSnapshotTailscaleFailureIsBestEffort(t *testing.T) {
	cfg := config.Default().Sandbox
	cfg.Enabled = true
	cfg.ConfPath = "/conf"
	var sawCmd string
	m := New(cfg)
	m.SetRunner(func(_ context.Context, name string, args ...string) ([]byte, error) {
		sawCmd = strings.Join(append([]string{name}, args...), " ")
		return nil, exec.ErrNotFound
	})
	m.SetReaders(
		func(string) ([]byte, error) { return []byte("100.64.1.10/32\n"), nil },
		func(context.Context) ([]byte, error) { return nil, nil },
	)

	snap, err := m.Snapshot(context.Background(), "")
	if err != nil {
		t.Fatalf("tailscale absence must not fail Snapshot: %v", err)
	}
	if sawCmd != "tailscale status --json" {
		t.Fatalf("default readTailscale argv = %q", sawCmd)
	}
	if len(snap.Devices) != 0 {
		t.Fatalf("expected empty devices, got %+v", snap.Devices)
	}
	if len(snap.Entries) != 1 || !snap.Entries[0].IsTailscale {
		t.Fatalf("entries = %+v", snap.Entries)
	}
}

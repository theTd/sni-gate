// Package sandbox owns the LAN sandbox scope: which IPv4 addresses or CIDR
// ranges are forced through the approval gate, and which MACs must lose IPv6
// egress.
//
// The firewall itself belongs to deploy/router/sni-gate-fw.sh, which owns
// /etc/sni-gate/sandbox-cidrs.conf (<cidr> [mac] per line). This package never
// edits that file and never builds a shell string: every mutation execs the
// script with an explicit argv, and every input is validated first.
package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"sni-gate/pkg/config"
)

// ErrInvalid marks input the operator can fix (a bad CIDR, a protected address,
// a malformed MAC). Callers map it to HTTP 400; anything else is a backend
// failure (502).
var ErrInvalid = errors.New("invalid sandbox input")

// cmdTimeout bounds every external command. The firewall script re-applies the
// whole rule set, so it must never hang the HTTP handler.
const cmdTimeout = 15 * time.Second

// MinPrefix is the widest range the UI accepts. Anything wider would swallow
// the gateway or the whole LAN, so /0../15 is rejected by ValidateCIDR.
const MinPrefix = 16

// Entry is one line of sandbox-cidrs.conf plus its live IPv6 view.
type Entry struct {
	CIDR string `json:"cidr"`
	// MAC is the MAC written in the config file for a /32 entry (optional).
	MAC string `json:"mac,omitempty"`
	// IsSubnet is true for any prefix shorter than /32: those entries have no
	// single MAC in the config and collect every MAC of the range at apply time.
	IsSubnet bool `json:"is_subnet"`
	// IsTailscale is true when CIDR lies within RFC 6598 CGNAT (100.64.0.0/10),
	// which arrives on the L3 tailscale0 interface and has no L2 MAC.
	IsTailscale    bool     `json:"is_tailscale"`
	MatchedDevices int      `json:"matched_devices"`
	IPv6MACs       []string `json:"ipv6_macs"`
}

// Device is one host known from the LAN neighbour table, DHCP leases, or
// Tailscale peer list.
type Device struct {
	IP       string `json:"ip"`
	MAC      string `json:"mac"`
	Hostname string `json:"hostname"`
	// State is a neighbour state (REACHABLE, STALE, DELAY, ...), "DHCP" for a
	// lease-only LAN host, or "TAILSCALE" / "TAILSCALE (离线)" for Tailscale peers.
	State       string `json:"state"`
	Interface   string `json:"interface,omitempty"`
	InSandbox   bool   `json:"in_sandbox"`
	MatchedCIDR string `json:"matched_cidr,omitempty"`
	IsCaller    bool   `json:"is_caller"`
}

// Snapshot is the whole sandbox view returned by the API.
type Snapshot struct {
	Enabled      bool     `json:"enabled"`
	CallerIP     string   `json:"caller_ip"`
	Entries      []Entry  `json:"entries"`
	Devices      []Device `json:"devices"`
	ProtectedIPs []string `json:"protected_ips"`
	// Output is the trimmed stdout/stderr of the last mutating script run.
	Output string `json:"output,omitempty"`
}

// Lease is one dnsmasq DHCP lease.
type Lease struct {
	IP       string
	MAC      string
	Hostname string
}

// Neigh is one `ip neigh show` line.
type Neigh struct {
	IP    string
	MAC   string
	State string
}

// tailscaleBlock is RFC 6598 CGNAT (100.64.0.0/10), used by Tailscale.
var tailscaleBlock = netip.MustParsePrefix("100.64.0.0/10")

// privateBlocks are the RFC1918 LAN ranges (used for DHCP/neigh discovery).
var privateBlocks = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

// allowedBlocks are the only ranges a sandbox entry may cover: RFC1918 + RFC6598 (Tailscale).
var allowedBlocks = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	tailscaleBlock,
}

// neighStates are the trailing keywords `ip neigh` may print. Anything else in
// the line ("dev", "eth0", "lladdr", "router", "used") is ignored.
var neighStates = map[string]int{
	"REACHABLE": 3,
	"DELAY":     2,
	"PROBE":     2,
	"PERMANENT": 2,
	"NOARP":     2,
	"STALE":     2,
	"UNKNOWN":   1,
}

// ValidateCIDR canonicalises and vets one sandbox entry.
//   - "10.0.1.11"        -> 10.0.1.11/32
//   - "10.0.1.5/24"      -> 10.0.1.0/24 (masked)
//   - "0.0.0.0/0", "10.0.0.0/8" (prefix < 16), IPv6, garbage, whitespace and any
//     range that covers a protected address are rejected.
func ValidateCIDR(raw string, protected []netip.Addr) (netip.Prefix, error) {
	p, err := parseIPv4Prefix(raw, MinPrefix)
	if err != nil {
		return netip.Prefix{}, err
	}
	if !inAllowedBlock(p) {
		return netip.Prefix{}, fmt.Errorf("%w: cidr %s 不是内网或 Tailscale 网段（只允许 10.0.0.0/8、172.16.0.0/12、192.168.0.0/16、100.64.0.0/10）", ErrInvalid, p)
	}
	for _, ip := range protected {
		if !ip.IsValid() {
			continue
		}
		if p.Contains(ip) {
			return netip.Prefix{}, fmt.Errorf("%w: cidr %s covers protected address %s（该地址受保护，不允许加入沙箱）", ErrInvalid, p, ip)
		}
	}
	return p, nil
}

// parseIPv4Prefix accepts a bare IPv4 or an IPv4 CIDR and returns the masked
// prefix. minBits is the narrowest-acceptable prefix length (MinPrefix for
// entries, 0 for deletions of ranges written by an older config).
func parseIPv4Prefix(raw string, minBits int) (netip.Prefix, error) {
	if raw == "" {
		return netip.Prefix{}, fmt.Errorf("%w: cidr 不能为空", ErrInvalid)
	}
	for _, r := range raw {
		// Printable ASCII only: this rejects whitespace, control characters,
		// full-width digits and any smuggling attempt in one place.
		if r <= 0x20 || r > 0x7e {
			return netip.Prefix{}, fmt.Errorf("%w: cidr %q 含空白或控制字符", ErrInvalid, raw)
		}
	}
	var p netip.Prefix
	if strings.Contains(raw, "/") {
		parsed, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%w: cidr %q 不是合法的 IPv4 网段", ErrInvalid, raw)
		}
		p = parsed.Masked()
	} else {
		a, err := netip.ParseAddr(raw)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%w: %q 不是合法的 IPv4 地址", ErrInvalid, raw)
		}
		p = netip.PrefixFrom(a, 32)
	}
	if !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("%w: cidr %q 必须是 IPv4（不支持 IPv6）", ErrInvalid, raw)
	}
	if p.Bits() < minBits || p.Bits() > 32 {
		return netip.Prefix{}, fmt.Errorf("%w: cidr %s 前缀长度必须在 %d..32（拒绝 /0../15 这类过宽网段）", ErrInvalid, p, minBits)
	}
	return p, nil
}

// inAllowedBlock reports whether the whole prefix lies inside one RFC1918 or
// RFC6598 (Tailscale) block. p is masked, so testing its network address plus
// its length is exact.
func inAllowedBlock(p netip.Prefix) bool {
	for _, b := range allowedBlocks {
		if b.Contains(p.Addr()) && p.Bits() >= b.Bits() {
			return true
		}
	}
	return false
}

// isTailscalePrefix reports whether p lies wholly within 100.64.0.0/10.
func isTailscalePrefix(p netip.Prefix) bool {
	return p.IsValid() && p.Addr().Is4() && tailscaleBlock.Contains(p.Addr()) && p.Bits() >= tailscaleBlock.Bits()
}

// ValidateMAC normalises an optional MAC. An empty value means "auto-discover"
// and is valid; anything else must be a 6-byte Ethernet address.
func ValidateMAC(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	hw, err := net.ParseMAC(s)
	if err != nil {
		return "", fmt.Errorf("%w: mac %q 不是合法的 MAC 地址", ErrInvalid, raw)
	}
	if len(hw) != 6 {
		return "", fmt.Errorf("%w: mac %q 必须是 6 字节以太网地址", ErrInvalid, raw)
	}
	return hw.String(), nil
}

// ParseConf reads sandbox-cidrs.conf. Comments and blank lines are skipped,
// unparsable lines are dropped instead of breaking the whole listing, and the
// first occurrence of a CIDR wins.
func ParseConf(r io.Reader) []Entry {
	entries := []Entry{}
	seen := map[string]bool{}
	if r == nil {
		return entries
	}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		p, err := parseIPv4Prefix(fields[0], 0)
		if err != nil {
			continue
		}
		key := p.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		e := Entry{
			CIDR:        key,
			IsSubnet:    p.Bits() < 32,
			IsTailscale: isTailscalePrefix(p),
			IPv6MACs:    []string{},
		}
		if len(fields) > 1 {
			if mac, err := ValidateMAC(fields[1]); err == nil {
				e.MAC = mac
			}
		}
		entries = append(entries, e)
	}
	return entries
}

// ParseLeases reads a dnsmasq lease file (<expiry> <mac> <ip> <hostname>
// <clientid>). Hostname "*" (no name) renders as "". Only RFC1918 IPv4 hosts
// with a 6-byte MAC are kept.
func ParseLeases(r io.Reader) []Lease {
	leases := []Lease{}
	if r == nil {
		return leases
	}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		mac, err := ValidateMAC(fields[1])
		if err != nil || mac == "" {
			continue
		}
		a, err := netip.ParseAddr(fields[2])
		if err != nil || !a.Is4() || !isPrivateAddr(a) {
			continue
		}
		leases = append(leases, Lease{IP: a.String(), MAC: mac, Hostname: sanitizeHostname(fields[3])})
	}
	return leases
}

// ParseNeigh reads `ip neigh show dev <iface>` output. IPv6 lines, non-RFC1918
// addresses, lines without lladdr and FAILED/INCOMPLETE states are dropped.
func ParseNeigh(r io.Reader) []Neigh {
	neighs := []Neigh{}
	if r == nil {
		return neighs
	}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		a, err := netip.ParseAddr(fields[0])
		if err != nil || !a.Is4() || !isPrivateAddr(a) {
			continue
		}
		mac := ""
		state := ""
		rank0 := 0
		bad := false
		for i := 0; i < len(fields); i++ {
			switch {
			case fields[i] == "lladdr" && i+1 < len(fields):
				mac = fields[i+1]
			case fields[i] == "FAILED" || fields[i] == "INCOMPLETE":
				// Nothing trustworthy in this line: drop it entirely.
				bad = true
			default:
				if rk, ok := neighStates[strings.ToUpper(fields[i])]; ok && rk > rank0 {
					rank0 = rk
					state = strings.ToUpper(fields[i])
				}
			}
		}
		if bad {
			continue
		}
		m, err := ValidateMAC(mac)
		if err != nil || m == "" {
			continue
		}
		if state == "" {
			state = "UNKNOWN"
		}
		neighs = append(neighs, Neigh{IP: a.String(), MAC: m, State: state})
	}
	return neighs
}

// tailscaleStatus mirrors the subset of `tailscale status --json` we consume.
type tailscaleStatus struct {
	Self *tailscalePeer            `json:"Self"`
	Peer map[string]*tailscalePeer `json:"Peer"`
}

type tailscalePeer struct {
	HostName     string   `json:"HostName"`
	DNSName      string   `json:"DNSName"`
	TailscaleIPs []string `json:"TailscaleIPs"`
	Online       bool     `json:"Online"`
}

// ParseTailscaleStatus parses `tailscale status --json` output into Device
// records for remote peers with an IPv4 address in 100.64.0.0/10. Self IPs are
// excluded; malformed input returns an empty slice.
func ParseTailscaleStatus(raw []byte) []Device {
	peers := []Device{}
	if len(bytes.TrimSpace(raw)) == 0 {
		return peers
	}
	var st tailscaleStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return peers
	}
	selfIPs := map[netip.Addr]struct{}{}
	if st.Self != nil {
		for _, s := range st.Self.TailscaleIPs {
			if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil && a.Is4() {
				selfIPs[a] = struct{}{}
			}
		}
	}
	for _, p := range st.Peer {
		if p == nil {
			continue
		}
		var ip netip.Addr
		for _, s := range p.TailscaleIPs {
			a, err := netip.ParseAddr(strings.TrimSpace(s))
			if err == nil && a.Is4() && tailscaleBlock.Contains(a) {
				ip = a
				break
			}
		}
		if !ip.IsValid() {
			continue
		}
		if _, isSelf := selfIPs[ip]; isSelf {
			continue
		}
		host := sanitizeHostname(p.HostName)
		if host == "" {
			dns := strings.TrimSuffix(strings.TrimSpace(p.DNSName), ".")
			if dot := strings.IndexByte(dns, '.'); dot >= 0 {
				dns = dns[:dot]
			}
			host = sanitizeHostname(dns)
		}
		state := "TAILSCALE (离线)"
		if p.Online {
			state = "TAILSCALE"
		}
		peers = append(peers, Device{
			IP:        ip.String(),
			MAC:       "",
			Hostname:  host,
			State:     state,
			Interface: "tailscale0",
		})
	}
	sort.Slice(peers, func(i, j int) bool {
		if peers[i].IP != peers[j].IP {
			return ipLess(peers[i].IP, peers[j].IP)
		}
		if peers[i].State != peers[j].State {
			return peers[i].State == "TAILSCALE"
		}
		return peers[i].Hostname < peers[j].Hostname
	})
	return peers
}

// Manager owns the sandbox view and every mutation.
type Manager struct {
	cfg config.Sandbox
	mu  sync.Mutex

	// Injectable seams. runCmd execs a program with an argv slice — never
	// "sh -c", so no operator string can ever reach a shell.
	runCmd        func(ctx context.Context, name string, args ...string) ([]byte, error)
	readFile      func(path string) ([]byte, error)
	readNeigh     func(ctx context.Context) ([]byte, error)
	readTailscale func(ctx context.Context) ([]byte, error)
}

// New builds a Manager. ConfPath/LeasesPath/Interface come from the config; the
// script is executed directly (it carries its own #!/bin/sh shebang).
func New(cfg config.Sandbox) *Manager {
	m := &Manager{cfg: cfg}
	m.runCmd = runCommand
	m.readFile = os.ReadFile
	m.readNeigh = func(ctx context.Context) ([]byte, error) {
		return runCommand(ctx, "ip", "neigh", "show", "dev", cfg.Interface)
	}
	m.readTailscale = func(ctx context.Context) ([]byte, error) {
		return m.runCmd(ctx, "tailscale", "status", "--json")
	}
	return m
}

// Config returns the manager's configuration (read-only use).
func (m *Manager) Config() config.Sandbox { return m.cfg }

// SetRunner replaces the command runner. Tests use it to assert the exact argv;
// production keeps the direct-exec default.
func (m *Manager) SetRunner(fn func(ctx context.Context, name string, args ...string) ([]byte, error)) {
	if fn != nil {
		m.runCmd = fn
	}
}

// SetReaders replaces the file and neighbour readers (tests only).
func (m *Manager) SetReaders(readFile func(string) ([]byte, error), readNeigh func(context.Context) ([]byte, error)) {
	if readFile != nil {
		m.readFile = readFile
	}
	if readNeigh != nil {
		m.readNeigh = readNeigh
	}
}

// SetTailscaleReader replaces the `tailscale status --json` reader (tests only).
func (m *Manager) SetTailscaleReader(fn func(context.Context) ([]byte, error)) {
	if fn != nil {
		m.readTailscale = fn
	}
}

// runCommand execs one program with a hard timeout and returns combined output.
func runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	return cmd.CombinedOutput()
}

// Snapshot assembles the current view: configured entries, LAN devices from the
// neighbour table plus DHCP leases, Tailscale peers, and the IPv6 MAC set each
// entry expands to.
func (m *Manager) Snapshot(ctx context.Context, callerIP string) (Snapshot, error) {
	entries, err := m.readEntries()
	if err != nil {
		return Snapshot{}, err
	}
	lanIface := strings.TrimSpace(m.cfg.Interface)
	if lanIface == "" {
		lanIface = "eth0"
	}
	devices := mergeDevices(m.readLeases(), m.readNeighs(ctx), m.readTailscalePeers(ctx), lanIface, m.protectedAddrs())

	snap := Snapshot{
		Enabled:      m.cfg.Enabled,
		CallerIP:     normalizeIP(callerIP),
		Entries:      entries,
		Devices:      devices,
		ProtectedIPs: append([]string{}, m.cfg.ProtectedIPs...),
	}
	m.annotate(&snap)
	return snap, nil
}

// annotate fills InSandbox/MatchedCIDR/IsCaller per device and
// MatchedDevices/IPv6MACs per entry. The most specific matching prefix wins.
func (m *Manager) annotate(snap *Snapshot) {
	prefixes := make([]netip.Prefix, len(snap.Entries))
	for i, e := range snap.Entries {
		if p, err := netip.ParsePrefix(e.CIDR); err == nil && p.IsValid() {
			prefixes[i] = p
		}
	}
	counts := make([]int, len(snap.Entries))
	macSets := make([]map[string]struct{}, len(snap.Entries))
	for i, e := range snap.Entries {
		macSets[i] = map[string]struct{}{}
		if e.MAC != "" {
			macSets[i][e.MAC] = struct{}{}
		}
	}
	for di := range snap.Devices {
		d := &snap.Devices[di]
		if snap.CallerIP != "" && d.IP == snap.CallerIP {
			d.IsCaller = true
		}
		a, err := netip.ParseAddr(d.IP)
		if err != nil {
			continue
		}
		// Every entry that contains the device contributes its MAC: a /24 really
		// does make the script block every MAC inside it, whatever more specific
		// lines also exist. MatchedCIDR shows the most specific one instead.
		best := -1
		for i, p := range prefixes {
			if !p.IsValid() || !p.Contains(a) {
				continue
			}
			counts[i]++
			if d.MAC != "" {
				macSets[i][d.MAC] = struct{}{}
			}
			if best < 0 || p.Bits() > prefixes[best].Bits() {
				best = i
			}
		}
		if best < 0 {
			continue
		}
		d.InSandbox = true
		d.MatchedCIDR = snap.Entries[best].CIDR
	}
	for i := range snap.Entries {
		snap.Entries[i].MatchedDevices = counts[i]
		snap.Entries[i].IPv6MACs = sortedStrings(macSets[i])
	}
}

// Add validates the input and runs `sni-gate-fw.sh add-cidr <cidr> [mac]`.
func (m *Manager) Add(ctx context.Context, rawCIDR, rawMAC, callerIP string) (Snapshot, error) {
	p, err := ValidateCIDR(rawCIDR, m.protectedAddrs())
	if err != nil {
		return Snapshot{}, err
	}
	mac, err := ValidateMAC(rawMAC)
	if err != nil {
		return Snapshot{}, err
	}
	args := []string{"add-cidr", p.String()}
	if mac != "" {
		args = append(args, mac)
	}
	return m.mutate(ctx, callerIP, args...)
}

// Delete canonicalises the CIDR and runs `sni-gate-fw.sh del-cidr <cidr>`.
// Deleting is always allowed — even for a range that covers a protected address
// — so a bad entry written earlier can always be removed. The script only drops
// that one line from the config and re-applies the rules.
func (m *Manager) Delete(ctx context.Context, rawCIDR, callerIP string) (Snapshot, error) {
	p, err := parseIPv4Prefix(rawCIDR, 0)
	if err != nil {
		return Snapshot{}, err
	}
	return m.mutate(ctx, callerIP, "del-cidr", p.String())
}

// Apply runs `sni-gate-fw.sh apply` (full re-apply, including the IPv6 MAC set).
func (m *Manager) Apply(ctx context.Context, callerIP string) (Snapshot, error) {
	return m.mutate(ctx, callerIP, "apply")
}

// Count is a cheap entry count for /api/status: it parses the config file only.
func (m *Manager) Count() int {
	if !m.cfg.Enabled || m.cfg.ConfPath == "" {
		return 0
	}
	raw, err := m.readFile(m.cfg.ConfPath)
	if err != nil {
		return 0
	}
	return len(ParseConf(bytes.NewReader(raw)))
}

// mutate serialises every script run and returns a fresh snapshot afterwards.
func (m *Manager) mutate(ctx context.Context, callerIP string, args ...string) (Snapshot, error) {
	if strings.TrimSpace(m.cfg.ScriptPath) == "" {
		return Snapshot{}, fmt.Errorf("%w: sandbox.script_path 未配置", ErrInvalid)
	}
	m.mu.Lock()
	out, err := m.runCmd(ctx, m.cfg.ScriptPath, args...)
	m.mu.Unlock()
	if err != nil {
		msg := fmt.Sprintf("%s %s 失败: %v", filepath.Base(m.cfg.ScriptPath), strings.Join(args, " "), err)
		if tail := tailLines(out, 3); tail != "" {
			msg += " · " + tail
		}
		return Snapshot{}, errors.New(msg)
	}
	snap, err := m.Snapshot(ctx, callerIP)
	if err != nil {
		return Snapshot{}, err
	}
	snap.Output = trimOutput(out)
	return snap, nil
}

func (m *Manager) readEntries() ([]Entry, error) {
	if m.cfg.ConfPath == "" {
		return []Entry{}, nil
	}
	raw, err := m.readFile(m.cfg.ConfPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return []Entry{}, nil
		}
		return nil, fmt.Errorf("读取沙箱名单 %s 失败: %w", m.cfg.ConfPath, err)
	}
	return ParseConf(bytes.NewReader(raw)), nil
}

// readLeases is best effort: no lease file (or an unreadable one) simply means
// no DHCP-only devices are listed.
func (m *Manager) readLeases() []Lease {
	if m.cfg.LeasesPath == "" {
		return []Lease{}
	}
	raw, err := m.readFile(m.cfg.LeasesPath)
	if err != nil {
		return []Lease{}
	}
	return ParseLeases(bytes.NewReader(raw))
}

// readNeighs is best effort too: a missing `ip` or a dead interface must not
// break the sandbox tab.
func (m *Manager) readNeighs(ctx context.Context) []Neigh {
	out, err := m.readNeigh(ctx)
	if err != nil {
		return []Neigh{}
	}
	return ParseNeigh(bytes.NewReader(out))
}

// readTailscalePeers is best effort: if `tailscale` is absent or fails, return
// empty peers without failing Snapshot.
func (m *Manager) readTailscalePeers(ctx context.Context) []Device {
	if m.readTailscale == nil {
		return []Device{}
	}
	out, err := m.readTailscale(ctx)
	if err != nil {
		return []Device{}
	}
	return ParseTailscaleStatus(out)
}

func (m *Manager) protectedAddrs() []netip.Addr {
	out := make([]netip.Addr, 0, len(m.cfg.ProtectedIPs))
	for _, raw := range m.cfg.ProtectedIPs {
		if a, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil && a.Is4() {
			out = append(out, a)
		}
	}
	return out
}

// mergeDevices joins the neighbour table (live state), DHCP leases (host names
// and asleep devices) and Tailscale peers, drops protected addresses and sorts
// by IP.
func mergeDevices(leases []Lease, neighs []Neigh, tsPeers []Device, lanIface string, protected []netip.Addr) []Device {
	byIP := make(map[string]*Device, len(neighs)+len(leases)+len(tsPeers))
	states := make(map[string]int, len(neighs))
	for _, n := range neighs {
		if isProtectedIP(n.IP, protected) {
			continue
		}
		if prev, ok := byIP[n.IP]; ok {
			if rk, ok := neighStates[n.State]; ok && rk > states[n.IP] {
				prev.MAC = n.MAC
				prev.State = n.State
				states[n.IP] = rk
			}
			continue
		}
		byIP[n.IP] = &Device{IP: n.IP, MAC: n.MAC, State: n.State, Interface: lanIface}
		states[n.IP] = neighStates[n.State]
	}
	for _, l := range leases {
		if isProtectedIP(l.IP, protected) {
			continue
		}
		if d, ok := byIP[l.IP]; ok {
			if d.Hostname == "" {
				d.Hostname = l.Hostname
			}
			if d.MAC == "" {
				d.MAC = l.MAC
			}
			continue
		}
		byIP[l.IP] = &Device{IP: l.IP, MAC: l.MAC, Hostname: l.Hostname, State: "DHCP", Interface: lanIface}
	}
	for _, p := range tsPeers {
		if isProtectedIP(p.IP, protected) {
			continue
		}
		if prev, ok := byIP[p.IP]; ok {
			if prev.Interface == "tailscale0" && prev.State != "TAILSCALE" && p.State == "TAILSCALE" {
				cp := p
				byIP[p.IP] = &cp
			}
			continue
		}
		cp := p
		if cp.Interface == "" {
			cp.Interface = "tailscale0"
		}
		byIP[p.IP] = &cp
	}
	out := make([]Device, 0, len(byIP))
	for _, d := range byIP {
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool { return ipLess(out[i].IP, out[j].IP) })
	return out
}

func ipLess(a, b string) bool {
	aa, errA := netip.ParseAddr(a)
	bb, errB := netip.ParseAddr(b)
	if errA != nil || errB != nil {
		return a < b
	}
	return aa.Compare(bb) < 0
}

func isProtectedIP(ip string, protected []netip.Addr) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, p := range protected {
		if p == a {
			return true
		}
	}
	return false
}

func isPrivateAddr(a netip.Addr) bool {
	for _, b := range privateBlocks {
		if b.Contains(a) {
			return true
		}
	}
	return false
}

func normalizeIP(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String()
	}
	return s
}

func sanitizeHostname(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "*" || s == "" {
		return ""
	}
	const maxHostname = 63
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		if b.Len() >= maxHostname {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

func sortedStrings(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// trimOutput keeps the script summary readable inside a JSON response.
func trimOutput(out []byte) string {
	s := strings.TrimSpace(string(out))
	const maxRunes = 2000
	if r := []rune(s); len(r) > maxRunes {
		return string(r[:maxRunes]) + "…"
	}
	return s
}

func tailLines(out []byte, n int) string {
	s := strings.TrimSpace(string(out))
	if s == "" || n <= 0 {
		return ""
	}
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return trimOutput([]byte(strings.Join(lines, " | ")))
}

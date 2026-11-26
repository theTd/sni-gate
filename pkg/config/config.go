// Package config loads and validates the sni-gate YAML configuration.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// ActionDirect dials the original destination directly.
const ActionDirect = "exit-direct"

// ActionDeny rejects the connection without enqueueing it.
const ActionDeny = "exit-deny"

// Mihomo holds the Clash-compatible API connection details.
type Mihomo struct {
	API        string        `yaml:"api"`
	SecretFile string        `yaml:"secret_file"`
	Timeout    time.Duration `yaml:"timeout"`
}

// Gate holds the inline transparent proxy knobs.
type Gate struct {
	TCPListen       string        `yaml:"tcp_listen"`
	UDPListen       string        `yaml:"udp_listen"`
	PeekTimeout     time.Duration `yaml:"peek_timeout"`
	TCPPeekMax      int           `yaml:"tcp_peek_max"`
	UDPPeekMax      int           `yaml:"udp_peek_max"`
	QueueMax        int           `yaml:"queue_max"`
	DirectMark      int           `yaml:"direct_mark"`
	ForceQUICReject bool          `yaml:"force_quic_reject"`
	// IPOnlyAction decides flows that carry no host name at all (no SNI, no
	// HTTP Host, no QUIC SNI). Empty means strict whitelist: enqueue and reject.
	// It accepts exit-direct, exit-deny, a configured exit, or socks5://host:port.
	IPOnlyAction string `yaml:"ip_only_action"`
	// UnmatchedAction decides named flows that match neither an explicit rule nor
	// default_direct_files. Empty means the strict whitelist (enqueue and reject).
	// It accepts the same values as ip_only_action.
	UnmatchedAction string `yaml:"unmatched_action"`
	// STUNAction decides RFC 5389 STUN flows (UDP or TCP, any port) when no
	// explicit rule matches. Empty inherits ip_only_action.
	STUNAction string            `yaml:"stun_action"`
	Exits      map[string]string `yaml:"exits"`
	// DefaultDirectFiles lists dnsmasq/Mihomo domain files that are routed
	// straight out of the WAN (exit-direct) without ever entering the approval
	// queue. Explicit rules in state.json always win over these files.
	DefaultDirectFiles []string `yaml:"default_direct_files"`
}

// Sandbox holds the LAN sandbox scope knobs. The scope itself lives in a text
// file owned by sni-gate-fw.sh (<cidr> [mac] per line); the UI only ever edits
// it through that script, never directly.
type Sandbox struct {
	Enabled    bool   `yaml:"enabled"`
	ScriptPath string `yaml:"script_path"`
	ConfPath   string `yaml:"conf_path"`
	LeasesPath string `yaml:"leases_path"`
	Interface  string `yaml:"interface"`
	// ProtectedIPs are the addresses that may never be sandboxed (the gateway by
	// default). A CIDR that contains any of them is rejected.
	ProtectedIPs []string `yaml:"protected_ips"`
}

// Config is the root document.
type Config struct {
	Listen      string  `yaml:"listen"`
	StatePath   string  `yaml:"state_path"`
	JournalPath string  `yaml:"journal_path"`
	RulesDir    string  `yaml:"rules_dir"`
	Mihomo      Mihomo  `yaml:"mihomo"`
	Gate        Gate    `yaml:"gate"`
	Sandbox     Sandbox `yaml:"sandbox"`
}

// Default returns the documented defaults.
func Default() Config {
	return Config{
		Listen:      "127.0.0.1:18080",
		StatePath:   "/etc/sni-gate/state.json",
		JournalPath: "/etc/sni-gate/state.jsonl",
		RulesDir:    "/root/.config/mihomo/rules",
		Mihomo: Mihomo{
			API:        "http://127.0.0.1:9092",
			SecretFile: "/etc/sni-gate/mihomo.secret",
			Timeout:    5 * time.Second,
		},
		Gate: Gate{
			TCPListen:   "127.0.0.1:18443",
			UDPListen:   "127.0.0.1:18443",
			PeekTimeout: 500 * time.Millisecond,
			TCPPeekMax:  16384,
			UDPPeekMax:  1500,
			QueueMax:    200000,
			DirectMark:  255,
			Exits:       map[string]string{},
		},
		Sandbox: Sandbox{
			Enabled:      false,
			ScriptPath:   "/usr/sbin/sni-gate-fw.sh",
			ConfPath:     "/etc/sni-gate/sandbox-cidrs.conf",
			LeasesPath:   "/tmp/dhcp.leases",
			Interface:    "eth0",
			ProtectedIPs: []string{"10.0.0.1"},
		},
	}
}

// Load reads path and applies defaults for absent fields.
func Load(path string) (Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	return LoadBytes(raw)
}

// LoadBytes parses YAML and applies defaults.
func LoadBytes(raw []byte) (Config, error) {
	cfg := Default()
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse config: %w", err)
	}
	if cfg.Gate.Exits == nil {
		cfg.Gate.Exits = map[string]string{}
	}
	cfg.Gate.IPOnlyAction = strings.TrimSpace(cfg.Gate.IPOnlyAction)
	cfg.Gate.UnmatchedAction = strings.TrimSpace(cfg.Gate.UnmatchedAction)
	cfg.Gate.STUNAction = strings.TrimSpace(cfg.Gate.STUNAction)
	cfg.Gate.DefaultDirectFiles = trimPaths(cfg.Gate.DefaultDirectFiles)

	sb := &cfg.Sandbox
	sb.ScriptPath = strings.TrimSpace(sb.ScriptPath)
	sb.ConfPath = strings.TrimSpace(sb.ConfPath)
	sb.LeasesPath = strings.TrimSpace(sb.LeasesPath)
	sb.Interface = strings.TrimSpace(sb.Interface)
	if sb.ProtectedIPs == nil {
		// Omitted key keeps the gateway guard; an explicit (even empty) list is
		// honoured so an operator can narrow or widen the protection set.
		sb.ProtectedIPs = append([]string(nil), Default().Sandbox.ProtectedIPs...)
	} else if trimmed := trimPaths(sb.ProtectedIPs); trimmed == nil {
		sb.ProtectedIPs = []string{}
	} else {
		sb.ProtectedIPs = trimmed
	}
	return cfg, nil
}

// trimPaths trims whitespace around each path and drops empty entries. Existence
// is deliberately not required here: see LoadDefaultDirectFiles for the actual
// readability check at startup.
func trimPaths(paths []string) []string {
	if len(paths) == 0 {
		return nil
	}
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

var exitNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)

// ValidateActionSetting checks one gate action setting (ip_only_action,
// unmatched_action, stun_action). The value is shared by the file config and the
// UI settings endpoint so both accept exactly the same set:
//   - "" strict whitelist (enqueue and reject)
//   - exit-direct / exit-deny
//   - any key of exits
//   - socks5://<host:port> dialed directly, without an exits entry
//
// field names the setting in error messages so operators can tell which knob was
// rejected.
func ValidateActionSetting(field, action string, exits map[string]string) error {
	if field == "" {
		field = "action"
	}
	a := strings.TrimSpace(action)
	if a == "" {
		return nil
	}
	switch a {
	case ActionDirect, ActionDeny:
		return nil
	}
	if _, ok := exits[a]; ok {
		return nil
	}
	if addr, ok := strings.CutPrefix(a, "socks5://"); ok {
		p, err := netip.ParseAddrPort(addr)
		if err != nil {
			return fmt.Errorf("%s %q: %q is not host:port: %w", field, action, addr, err)
		}
		if p.Port() == 0 {
			return fmt.Errorf("%s %q: port must be non-zero", field, action)
		}
		return nil
	}
	return fmt.Errorf("%s %q must be empty (strict whitelist), %s, %s, a configured exit, or socks5://<host:port>", field, action, ActionDirect, ActionDeny)
}

// ValidateIPOnlyAction checks gate.ip_only_action. Kept as a thin wrapper so
// existing callers and their error strings stay unchanged.
func ValidateIPOnlyAction(action string, exits map[string]string) error {
	return ValidateActionSetting("ip_only_action", action, exits)
}

// Validate checks invariants that would otherwise fail at runtime.
func (c Config) Validate() error {
	var errs []error
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		errs = append(errs, fmt.Errorf("listen %q: %w", c.Listen, err))
	}
	if strings.TrimSpace(c.StatePath) == "" {
		errs = append(errs, errors.New("state_path must not be empty"))
	}
	if strings.TrimSpace(c.JournalPath) == "" {
		errs = append(errs, errors.New("journal_path must not be empty"))
	}
	if strings.TrimSpace(c.RulesDir) == "" {
		errs = append(errs, errors.New("rules_dir must not be empty"))
	}
	if c.Mihomo.Timeout <= 0 {
		errs = append(errs, errors.New("mihomo.timeout must be positive"))
	}
	g := c.Gate
	if _, _, err := net.SplitHostPort(g.TCPListen); err != nil {
		errs = append(errs, fmt.Errorf("gate.tcp_listen %q: %w", g.TCPListen, err))
	}
	if _, _, err := net.SplitHostPort(g.UDPListen); err != nil {
		errs = append(errs, fmt.Errorf("gate.udp_listen %q: %w", g.UDPListen, err))
	}
	if g.PeekTimeout <= 0 {
		errs = append(errs, errors.New("gate.peek_timeout must be positive"))
	}
	if g.TCPPeekMax < 1024 || g.TCPPeekMax > 65536 {
		errs = append(errs, fmt.Errorf("gate.tcp_peek_max %d out of range 1024..65536", g.TCPPeekMax))
	}
	if g.UDPPeekMax < 256 || g.UDPPeekMax > 65535 {
		errs = append(errs, fmt.Errorf("gate.udp_peek_max %d out of range 256..65535", g.UDPPeekMax))
	}
	if g.QueueMax <= 0 {
		errs = append(errs, errors.New("gate.queue_max must be positive"))
	}
	if g.DirectMark < 0 || g.DirectMark > 0x7fffffff {
		errs = append(errs, fmt.Errorf("gate.direct_mark %d out of range", g.DirectMark))
	}
	for name, addr := range g.Exits {
		if !exitNameRE.MatchString(name) {
			errs = append(errs, fmt.Errorf("exit name %q must match %s", name, exitNameRE))
			continue
		}
		if name == ActionDirect || name == ActionDeny {
			errs = append(errs, fmt.Errorf("exit name %q is a reserved built-in action", name))
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil || host == "" {
			errs = append(errs, fmt.Errorf("exit %q address %q is not host:port", name, addr))
			continue
		}
		p, err := netip.ParseAddrPort(net.JoinHostPort(host, port))
		if err != nil || p.Port() == 0 {
			errs = append(errs, fmt.Errorf("exit %q address %q is invalid", name, addr))
		}
	}
	if err := ValidateActionSetting("ip_only_action", g.IPOnlyAction, g.Exits); err != nil {
		errs = append(errs, fmt.Errorf("gate.%w", err))
	}
	if err := ValidateActionSetting("unmatched_action", g.UnmatchedAction, g.Exits); err != nil {
		errs = append(errs, fmt.Errorf("gate.%w", err))
	}
	if err := ValidateActionSetting("stun_action", g.STUNAction, g.Exits); err != nil {
		errs = append(errs, fmt.Errorf("gate.%w", err))
	}
	if sb := c.Sandbox; sb.Enabled {
		if strings.TrimSpace(sb.ScriptPath) == "" {
			errs = append(errs, errors.New("sandbox.script_path must not be empty"))
		}
		if strings.TrimSpace(sb.ConfPath) == "" {
			errs = append(errs, errors.New("sandbox.conf_path must not be empty"))
		}
		if strings.TrimSpace(sb.Interface) == "" {
			errs = append(errs, errors.New("sandbox.interface must not be empty"))
		}
		for _, raw := range sb.ProtectedIPs {
			a, err := netip.ParseAddr(strings.TrimSpace(raw))
			if err != nil || !a.Is4() {
				errs = append(errs, fmt.Errorf("sandbox.protected_ips %q is not a valid IPv4 address", raw))
			}
		}
	}
	return errors.Join(errs...)
}

// KnownExits returns the sorted set of usable exit actions (built-ins included).
func (c Config) KnownExits() []string {
	out := []string{ActionDeny, ActionDirect}
	for k := range c.Gate.Exits {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Package gate implements the inline TPROXY gate: sniff, match, approve or
// reject TCP and UDP flows without terminating TLS.
package gate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"sni-gate/pkg/queue"
	"sni-gate/pkg/rules"
	"sni-gate/pkg/sniff"
)

// Options are the runtime knobs of the gate.
type Options struct {
	TCPListen       string
	UDPListen       string
	PeekTimeout     time.Duration
	TCPPeekMax      int
	UDPPeekMax      int
	DirectMark      int
	ForceQUICReject bool
	// IPOnlyAction is used when a flow carries no host name at all. Empty keeps
	// the strict whitelist (enqueue and reject). A socks5://host:port value is
	// dialed directly without an exits entry.
	IPOnlyAction string
	// UnmatchedAction decides named flows that match neither an explicit rule nor
	// the default direct list. Empty keeps the strict whitelist (enqueue and
	// reject). Any accepted value makes the gate dial the sniffed domain name
	// through the exit, so remote DNS and Mihomo domain routing apply.
	UnmatchedAction string
	// STUNAction decides RFC 5389 STUN flows when no explicit rule matches. Empty
	// inherits IPOnlyAction.
	STUNAction  string
	Exits       map[string]string
	DialTimeout time.Duration
	UDPMax      int
	UDPIdle     time.Duration
	// DefaultDirect optionally lists domain suffixes that are dialed straight
	// out of the WAN without approval. Explicit store rules always win.
	DefaultDirect *rules.DefaultDirectList
}

func (o Options) withDefaults() Options {
	if o.PeekTimeout <= 0 {
		o.PeekTimeout = 500 * time.Millisecond
	}
	if o.TCPPeekMax <= 0 {
		o.TCPPeekMax = 16384
	}
	if o.UDPPeekMax <= 0 {
		o.UDPPeekMax = 1500
	}
	if o.DialTimeout <= 0 {
		o.DialTimeout = 5 * time.Second
	}
	if o.UDPMax <= 0 {
		o.UDPMax = 8192
	}
	if o.UDPIdle <= 0 {
		o.UDPIdle = time.Minute
	}
	return o
}

// Gate is the inline proxy instance.
type Gate struct {
	opts    Options
	rules   *rules.Store
	queue   *queue.Queue
	tracker *Tracker
	udp     *udpTable
	log     *slog.Logger
	dial    time.Duration
	reject  atomic.Bool
	ipOnly  atomic.Value // string
	unmatch atomic.Value // string
	stun    atomic.Value // string
	// defaultDirect is set once before Serve starts; it is never written again.
	defaultDirect *rules.DefaultDirectList
}

// defaultDirectRuleNote is stamped on synthetic rules created by the default
// direct list so operators can tell them apart from persisted rules.
const defaultDirectRuleNote = "default_direct"

// Synthetic rule identity for pure-IP flows handled by gate.ip_only_action.
// The id is stable so every such flow shares one action label in the tracker
// and stays distinguishable from persisted rules (no rule with this id can be
// stored: NewID emits hex only).
const (
	ipOnlyRuleID   = "ip-only-default"
	ipOnlyRuleNote = "ip_only_action"
)

// Synthetic rule identity for unmatched named flows handled by
// gate.unmatched_action and for STUN flows handled by gate.stun_action. Both ids
// are stable so every such flow shares one action label in the tracker and stays
// distinguishable from persisted rules (no rule with these ids can be stored:
// NewID emits hex only).
const (
	unmatchedRuleID   = "unmatched-default"
	unmatchedRuleNote = "unmatched_action"
	stunRuleID        = "stun-default"
	stunRuleNote      = "stun_action"
)

// dotPort is DoT (853/tcp) and DoQ (853/udp). Port 853 is never auto-allowed
// from the default direct list: otherwise dns.alidns.com / dot.pub would let a
// sandboxed device resolve China domains outside the approval gate, silently
// bypassing dns.nameserver-policy and the whole point of the gate.
const dotPort = 853

// New builds a gate. log may be nil.
func New(opts Options, store *rules.Store, q *queue.Queue, log *slog.Logger) *Gate {
	opts = opts.withDefaults()
	if log == nil {
		log = slog.Default()
	}
	g := &Gate{
		opts:          opts,
		rules:         store,
		queue:         q,
		tracker:       NewTracker(),
		udp:           newUDPTable(opts.UDPMax, opts.UDPIdle),
		log:           log,
		dial:          opts.DialTimeout,
		defaultDirect: opts.DefaultDirect,
	}
	g.reject.Store(opts.ForceQUICReject)
	g.ipOnly.Store(opts.IPOnlyAction)
	g.unmatch.Store(opts.UnmatchedAction)
	g.stun.Store(opts.STUNAction)
	return g
}

// Tracker exposes the active connection registry.
func (g *Gate) Tracker() *Tracker { return g.tracker }

// SetForceQUICReject toggles the "reject unmatched UDP/443" behaviour.
func (g *Gate) SetForceQUICReject(v bool) { g.reject.Store(v) }

// IPOnlyAction returns the policy for flows without a sniffed host name.
func (g *Gate) IPOnlyAction() string {
	v, _ := g.ipOnly.Load().(string)
	return v
}

// SetIPOnlyAction updates the policy for flows without a sniffed host name.
// The UI calls this after validating with config.ValidateActionSetting.
func (g *Gate) SetIPOnlyAction(v string) { g.ipOnly.Store(v) }

// UnmatchedAction returns the policy for named flows that match no rule.
func (g *Gate) UnmatchedAction() string {
	v, _ := g.unmatch.Load().(string)
	return v
}

// SetUnmatchedAction updates the policy for unmatched named flows. Only new
// connections see the change: existing tracked flows keep their rule.
func (g *Gate) SetUnmatchedAction(v string) { g.unmatch.Store(v) }

// STUNAction returns the policy for STUN flows; empty inherits IPOnlyAction.
func (g *Gate) STUNAction() string {
	v, _ := g.stun.Load().(string)
	return v
}

// SetSTUNAction updates the STUN policy. Only new flows see the change.
func (g *Gate) SetSTUNAction(v string) { g.stun.Store(v) }

// SetDefaultDirect installs the default direct list. Call it before Serve: the
// field is read lock-free from every flow handler.
func (g *Gate) SetDefaultDirect(d *rules.DefaultDirectList) { g.defaultDirect = d }

// DefaultDirectCount reports how many domain suffixes the list holds.
func (g *Gate) DefaultDirectCount() int { return g.defaultDirect.Count() }

// decide returns the rule for one sniffed flow, in this fixed priority order:
//
//  1. explicit store rules (an operator can always force a domain or a bare IP
//     somewhere),
//  2. STUN flows via stun_action, when set,
//  3. pure-IP flows (no sniffed domain; an HTTP Host holding an IP literal counts
//     as none) via ip_only_action,
//  4. named flows on the default direct list, except DoT/DoQ,
//  5. any other named flow via unmatched_action.
//
// A dedicated policy action means the gate dials or drops the flow directly and
// never queues it. Only the strict whitelist (empty action) enqueues.
func (g *Gate) decide(req rules.Request, attr sniff.Attribution) (rules.Rule, bool) {
	if rule, ok := g.rules.Match(req); ok {
		return rule, true
	}
	if attr == sniff.AttrSTUN {
		if act := g.STUNAction(); act != "" {
			return rules.Rule{ID: stunRuleID, Action: act, Note: stunRuleNote}, true
		}
	}
	if isIPOnlyHost(req.Host) {
		if act := g.IPOnlyAction(); act != "" {
			return rules.Rule{ID: ipOnlyRuleID, Action: act, Note: ipOnlyRuleNote}, true
		}
		return rules.Rule{}, false
	}
	if req.DstPort != dotPort && g.defaultDirect.Matches(req.Host) {
		return rules.Rule{Action: rules.ActionDirect, Note: defaultDirectRuleNote}, true
	}
	if act := g.UnmatchedAction(); act != "" {
		// exit-direct on 853 would open DoT/DoQ outside the approval gate, which
		// is exactly what the strict policy exists to prevent. Every other exit
		// may be used: the flow still leaves through the configured proxy.
		if req.DstPort == dotPort && act == rules.ActionDirect {
			return rules.Rule{}, false
		}
		// OverrideDest makes socks5 dial the sniffed domain instead of the
		// original IP, so the exit resolves DNS remotely and Mihomo can route by
		// domain.
		overrideDest := true
		return rules.Rule{
			ID:           unmatchedRuleID,
			Action:       act,
			OverrideDest: &overrideDest,
			Note:         unmatchedRuleNote,
		}, true
	}
	return rules.Rule{}, false
}

// isIPOnlyHost reports whether host carries no usable host name: either empty
// or an IP literal. HTTP probes often send "Host: <ip>" (sniff reports the
// literal and attributes the flow as ip_only), so the check must not rely on
// an empty Host alone.
func isIPOnlyHost(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return true
	}
	_, err := netip.ParseAddr(strings.Trim(h, "[]"))
	return err == nil
}

// exitAddr resolves a rule action to a SOCKS5 endpoint. An inline
// socks5://<host:port> action is used as-is, so gate.ip_only_action and manually
// added rules can dial a proxy that is not present in gate.exits.
func (g *Gate) exitAddr(action string) (string, bool) {
	if addr, ok := strings.CutPrefix(action, "socks5://"); ok {
		return addr, addr != ""
	}
	addr, ok := g.opts.Exits[action]
	return addr, ok
}

// ForceQUICReject reports the current toggle.
func (g *Gate) ForceQUICReject() bool { return g.reject.Load() }

// Serve runs both listeners until ctx is cancelled.
func (g *Gate) Serve(ctx context.Context) error {
	ln, err := listenTCP(g.opts.TCPListen)
	if err != nil {
		return fmt.Errorf("listen tcp %s: %w", g.opts.TCPListen, err)
	}
	defer ln.Close()
	uc, err := listenUDP(g.opts.UDPListen)
	if err != nil {
		return fmt.Errorf("listen udp %s: %w", g.opts.UDPListen, err)
	}
	defer uc.Close()
	g.udp.start()
	defer g.udp.shutdown()

	go func() {
		<-ctx.Done()
		ln.Close()
		uc.Close()
	}()
	errCh := make(chan error, 2)
	go func() { errCh <- g.acceptLoop(ctx, ln) }()
	go func() { errCh <- g.udpLoop(ctx, uc) }()
	err = <-errCh
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func (g *Gate) acceptLoop(ctx context.Context, ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		src, serr := netip.ParseAddrPort(conn.RemoteAddr().String())
		dst, derr := netip.ParseAddrPort(conn.LocalAddr().String())
		if serr != nil || derr != nil {
			conn.Close()
			continue
		}
		go g.HandleTCP(conn, src, dst)
	}
}

func (g *Gate) udpLoop(ctx context.Context, uc *net.UDPConn) error {
	buf := make([]byte, 65535)
	for {
		n, src, dst, err := readUDP(uc, buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if n == 0 || !dst.IsValid() {
			continue
		}
		payload := append([]byte(nil), buf[:n]...)
		go g.HandleUDP(src, dst, payload)
	}
}

// HandleTCP processes one snooped connection. src is the client, orig is the
// destination the client dialed (from TPROXY).
func (g *Gate) HandleTCP(conn net.Conn, src, orig netip.AddrPort) {
	defer conn.Close()
	peeked := g.peekTCP(conn)
	if len(peeked) == 0 {
		return
	}
	res := sniff.SniffTCP(peeked)
	req := rules.Request{
		SrcIP:   src.Addr(),
		Host:    res.Host,
		DstIP:   orig.Addr(),
		DstPort: int(orig.Port()),
		Proto:   "tcp",
	}
	rule, ok := g.decide(req, res.Attribution)
	switch {
	case ok && rule.Action == rules.ActionDeny:
		g.reset(conn)
		return
	case !ok:
		g.enqueue(queue.Event{
			SrcIP:       src.Addr().String(),
			Host:        res.Host,
			DstIP:       orig.Addr().String(),
			DstPort:     int(orig.Port()),
			Proto:       "tcp",
			Attribution: string(res.Attribution),
		})
		g.reset(conn)
		return
	}
	g.forwardTCP(conn, peeked, src, orig, rule, res)
}

// peekTCP reads until the flow is classifiable, the peek budget is exhausted,
// or the client stops sending.
func (g *Gate) peekTCP(conn net.Conn) []byte {
	buf := make([]byte, g.opts.TCPPeekMax)
	total := 0
	deadline := time.Now().Add(g.opts.PeekTimeout)
	for total < len(buf) {
		_ = conn.SetReadDeadline(deadline)
		n, err := conn.Read(buf[total:])
		total += n
		if total > 0 && sniff.SniffTCP(buf[:total]).Protocol != "" {
			break
		}
		if err != nil {
			break
		}
	}
	_ = conn.SetReadDeadline(time.Time{})
	return buf[:total]
}

func (g *Gate) forwardTCP(client net.Conn, peeked []byte, src, orig netip.AddrPort, rule rules.Rule, res sniff.Result) {
	var upstream *net.TCPConn
	var err error
	switch rule.Action {
	case rules.ActionDirect:
		d := net.Dialer{Timeout: g.dial, Control: dialControl(g.opts.DirectMark)}
		var c net.Conn
		c, err = d.Dial("tcp", orig.String())
		if err == nil {
			var ok bool
			if upstream, ok = c.(*net.TCPConn); !ok {
				c.Close()
				err = errors.New("direct dial returned non-TCP socket")
			}
		}
	default:
		exitAddr, ok := g.exitAddr(rule.Action)
		if !ok {
			g.log.Warn("approved flow references unknown exit", "exit", rule.Action, "rule", rule.ID)
			return
		}
		domain := ""
		if rule.OverridesDest() && res.Host != "" {
			if _, perr := netip.ParseAddr(res.Host); perr != nil {
				domain = res.Host
			}
		}
		upstream, err = DialSOCKS5(context.Background(), exitAddr, domain, orig, g.dial)
	}
	if err != nil {
		// Never fall back to a direct connection on dial failure.
		g.log.Warn("exit dial failed", "src", src.String(), "dst", orig.String(), "exit", rule.Action, "err", err)
		return
	}
	defer upstream.Close()

	id := g.tracker.Register(ConnInfo{
		Proto:   "tcp",
		SrcIP:   src.Addr().String(),
		Host:    res.Host,
		DstIP:   orig.Addr().String(),
		DstPort: int(orig.Port()),
		Action:  rule.Action,
		RuleID:  rule.ID,
		Since:   time.Now().Unix(),
	}, func() {
		client.Close()
		upstream.Close()
	})
	defer g.tracker.Unregister(id)

	if _, err := writeFull(upstream, peeked); err != nil {
		return
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, client)
		closeWrite(upstream)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, upstream)
		closeWrite(client)
	}()
	wg.Wait()
}

// HandleUDP processes one snooped datagram.
func (g *Gate) HandleUDP(src, orig netip.AddrPort, payload []byte) {
	key := udpKey(src, orig)
	if s := g.udp.get(key); s != nil {
		if err := s.write(payload); err != nil {
			s.close()
		}
		return
	}
	maxPeek := len(payload)
	if maxPeek > g.opts.UDPPeekMax {
		maxPeek = g.opts.UDPPeekMax
	}
	res := sniff.SniffUDP(payload[:maxPeek], int(orig.Port()))
	req := rules.Request{
		SrcIP:   src.Addr(),
		Host:    res.Host,
		DstIP:   orig.Addr(),
		DstPort: int(orig.Port()),
		Proto:   "udp",
	}
	rule, ok := g.decide(req, res.Attribution)
	if ok && rule.Action == rules.ActionDeny {
		return
	}
	evt := queue.Event{
		SrcIP:       src.Addr().String(),
		Host:        res.Host,
		DstIP:       orig.Addr().String(),
		DstPort:     int(orig.Port()),
		Proto:       "udp",
		Attribution: string(res.Attribution),
	}
	// Every unmatched datagram is journaled synchronously and dropped. The
	// force_quic_reject toggle is surfaced to operators and recorded in the
	// queue attribution; the enforcement path is identical by design, so a
	// QUIC flow can never slip through before a rule exists.
	if !ok {
		g.enqueue(evt)
		return
	}
	sess, err := g.openUDPSession(src, orig, rule, res.Host)
	if err != nil {
		g.log.Warn("udp exit failed", "src", src.String(), "dst", orig.String(), "exit", rule.Action, "err", err)
		return
	}
	if !g.udp.add(key, sess) {
		sess.close()
		return
	}
	if err := sess.write(payload); err != nil {
		sess.close()
	}
}

func (g *Gate) enqueue(evt queue.Event) {
	if _, err := g.queue.Enqueue(evt); err != nil {
		g.log.Error("journal enqueue failed", "src", evt.SrcIP, "dst", evt.DstIP, "port", evt.DstPort, "err", err)
	}
}

func (g *Gate) reset(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = conn.Close()
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func writeFull(w io.Writer, b []byte) (int, error) {
	written := 0
	for len(b) > 0 {
		n, err := w.Write(b)
		written += n
		b = b[n:]
		if err != nil {
			return written, err
		}
		if n == 0 {
			return written, io.ErrUnexpectedEOF
		}
	}
	return written, nil
}

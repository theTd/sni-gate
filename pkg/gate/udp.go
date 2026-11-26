package gate

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"sni-gate/pkg/rules"
)

// udpSession is one NAT entry: client (src) -> original destination (orig).
type udpSession struct {
	key       string
	src       netip.AddrPort
	orig      netip.AddrPort
	domain    string
	upstream  *net.UDPConn
	socks     *socksUDP
	reply     *net.UDPConn
	trackerID string

	mu       sync.Mutex
	closed   bool
	lastSeen time.Time
	onClose  func(*udpSession)
}

func (s *udpSession) write(payload []byte) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("udp session closed")
	}
	s.lastSeen = time.Now()
	s.mu.Unlock()
	if s.socks != nil {
		return s.socks.WriteDatagram(s.upstream, s.domain, s.orig, payload)
	}
	_, err := s.upstream.Write(payload)
	return err
}

func (s *udpSession) idleSince(now time.Time, idle time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return now.Sub(s.lastSeen) > idle
}

func (s *udpSession) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	onClose := s.onClose
	s.mu.Unlock()
	if s.upstream != nil {
		s.upstream.Close()
	}
	if s.socks != nil {
		s.socks.Close()
	}
	if s.reply != nil {
		s.reply.Close()
	}
	if onClose != nil {
		onClose(s)
	}
}

func (s *udpSession) readLoop() {
	buf := make([]byte, 65535)
	for {
		n, _, err := s.upstream.ReadFromUDPAddrPort(buf)
		if err != nil {
			s.close()
			return
		}
		payload := buf[:n]
		if s.socks != nil {
			ok := false
			payload, ok = ParseDatagram(payload)
			if !ok {
				continue
			}
		}
		if _, err := s.reply.WriteToUDPAddrPort(payload, s.src); err != nil {
			s.close()
			return
		}
	}
}

type udpTable struct {
	mu       sync.Mutex
	sessions map[string]*udpSession
	max      int
	idle     time.Duration
	now      func() time.Time
	stop     chan struct{}
	wg       sync.WaitGroup
}

func newUDPTable(max int, idle time.Duration) *udpTable {
	if max <= 0 {
		max = 8192
	}
	if idle <= 0 {
		idle = time.Minute
	}
	return &udpTable{sessions: map[string]*udpSession{}, max: max, idle: idle, now: time.Now}
}

func (t *udpTable) start() {
	t.mu.Lock()
	if t.stop != nil {
		t.mu.Unlock()
		return
	}
	stop := make(chan struct{})
	t.stop = stop
	t.wg.Add(1)
	t.mu.Unlock()
	go func() {
		defer t.wg.Done()
		tick := time.NewTicker(t.idle / 4)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case now := <-tick.C:
				t.reap(now)
			}
		}
	}()
}

func (t *udpTable) shutdown() {
	t.mu.Lock()
	stop := t.stop
	t.stop = nil
	sessions := make([]*udpSession, 0, len(t.sessions))
	for _, s := range t.sessions {
		sessions = append(sessions, s)
	}
	t.sessions = map[string]*udpSession{}
	t.mu.Unlock()
	if stop != nil {
		close(stop)
	}
	t.wg.Wait()
	for _, s := range sessions {
		s.close()
	}
}

func (t *udpTable) get(key string) *udpSession {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.sessions[key]
}

func (t *udpTable) add(key string, s *udpSession) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.sessions) >= t.max {
		return false
	}
	t.sessions[key] = s
	return true
}

func (t *udpTable) remove(s *udpSession) {
	t.mu.Lock()
	if cur, ok := t.sessions[s.key]; ok && cur == s {
		delete(t.sessions, s.key)
	}
	t.mu.Unlock()
}

func (t *udpTable) reap(now time.Time) {
	t.mu.Lock()
	var stale []*udpSession
	for _, s := range t.sessions {
		if s.idleSince(now, t.idle) {
			stale = append(stale, s)
		}
	}
	t.mu.Unlock()
	for _, s := range stale {
		s.close()
	}
}

func (t *udpTable) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.sessions)
}

// openUDPSession builds the upstream relay for an approved UDP flow.
func (g *Gate) openUDPSession(src, orig netip.AddrPort, rule rules.Rule, host string) (*udpSession, error) {
	reply, err := newReplySocket(orig)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), g.dial)
	defer cancel()
	s := &udpSession{
		key:      udpKey(src, orig),
		src:      src,
		orig:     orig,
		reply:    reply,
		lastSeen: time.Now(),
	}
	switch rule.Action {
	case rules.ActionDirect:
		d := net.Dialer{Timeout: g.dial, Control: dialControl(g.opts.DirectMark)}
		c, err := d.DialContext(ctx, "udp", orig.String())
		if err != nil {
			reply.Close()
			return nil, err
		}
		uc, ok := c.(*net.UDPConn)
		if !ok {
			c.Close()
			reply.Close()
			return nil, errors.New("direct udp dial returned non-UDP socket")
		}
		s.upstream = uc
	default:
		exitAddr, ok := g.exitAddr(rule.Action)
		if !ok {
			reply.Close()
			return nil, errors.New("unknown exit " + rule.Action)
		}
		su, err := DialSOCKS5UDP(ctx, exitAddr, g.dial)
		if err != nil {
			reply.Close()
			return nil, err
		}
		uc, err := net.ListenUDP("udp", nil)
		if err != nil {
			su.Close()
			reply.Close()
			return nil, err
		}
		s.socks = su
		s.upstream = uc
		if rule.OverridesDest() && host != "" {
			if _, err := netip.ParseAddr(host); err != nil {
				s.domain = host
			}
		}
	}
	s.trackerID = g.tracker.Register(ConnInfo{
		Proto:   "udp",
		SrcIP:   src.Addr().String(),
		Host:    host,
		DstIP:   orig.Addr().String(),
		DstPort: int(orig.Port()),
		Action:  rule.Action,
		RuleID:  rule.ID,
		Since:   time.Now().Unix(),
	}, s.close)
	s.onClose = func(sess *udpSession) {
		g.tracker.Unregister(sess.trackerID)
		g.udp.remove(sess)
	}
	go s.readLoop()
	return s, nil
}

func udpKey(src, orig netip.AddrPort) string {
	return src.String() + "|" + orig.String()
}

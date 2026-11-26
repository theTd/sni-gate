package gate

import (
	"bytes"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"sni-gate/pkg/queue"
	"sni-gate/pkg/rules"
	"sni-gate/pkg/sniff"
	"sni-gate/pkg/testutil"
)

type socksResult struct {
	domain string
	first  []byte
	client string
	err    error
}

// startSocksEcho implements a minimal RFC 1928 CONNECT server that records the
// requested destination, captures the first payload bytes and echoes traffic.
func startSocksEcho(t *testing.T, expectLen int) (string, <-chan socksResult) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	resCh := make(chan socksResult, 1)
	go func() {
		var res socksResult
		conn, err := ln.Accept()
		if err != nil {
			res.err = err
			resCh <- res
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		var greeting [3]byte
		if _, err := io.ReadFull(conn, greeting[:]); err != nil {
			res.err = err
			resCh <- res
			return
		}
		if _, err := conn.Write([]byte{5, 0}); err != nil {
			res.err = err
			resCh <- res
			return
		}
		hdr := make([]byte, 4)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			res.err = err
			resCh <- res
			return
		}
		switch hdr[3] {
		case socksAtypDomain:
			var l [1]byte
			if _, err := io.ReadFull(conn, l[:]); err != nil {
				res.err = err
				resCh <- res
				return
			}
			name := make([]byte, l[0])
			if _, err := io.ReadFull(conn, name); err != nil {
				res.err = err
				resCh <- res
				return
			}
			res.domain = string(name)
		case socksAtypIPv4:
			a := make([]byte, 4)
			if _, err := io.ReadFull(conn, a); err != nil {
				res.err = err
				resCh <- res
				return
			}
		default:
			res.err = errUnexpectedAtyp
			resCh <- res
			return
		}
		var port [2]byte
		if _, err := io.ReadFull(conn, port[:]); err != nil {
			res.err = err
			resCh <- res
			return
		}
		if _, err := conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
			res.err = err
			resCh <- res
			return
		}
		res.first = make([]byte, expectLen)
		if _, err := io.ReadFull(conn, res.first); err != nil {
			res.err = err
			resCh <- res
			return
		}
		if _, err := conn.Write(res.first); err != nil {
			res.err = err
			resCh <- res
			return
		}
		conn.SetDeadline(time.Time{})
		_, _ = io.Copy(conn, conn)
		resCh <- res
	}()
	return ln.Addr().String(), resCh
}

var errUnexpectedAtyp = &socksError{"unexpected address type"}

type socksError struct{ msg string }

func (e *socksError) Error() string { return e.msg }

func testQueue(t *testing.T) *queue.Queue {
	t.Helper()
	q, err := queue.Open(filepath.Join(testutil.TempDir(t), "state.jsonl"), 1000)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { q.Close() })
	return q
}

func testStore(t *testing.T) *rules.Store {
	t.Helper()
	s := rules.NewStore(filepath.Join(testutil.TempDir(t), "state.json"))
	s.SetOnRevoke(func(r rules.Rule) {})
	return s
}

func newTestGate(t *testing.T, store *rules.Store, q *queue.Queue, exits map[string]string) *Gate {
	t.Helper()
	return New(Options{
		PeekTimeout: 300 * time.Millisecond,
		TCPPeekMax:  16384,
		DirectMark:  255,
		Exits:       exits,
		DialTimeout: 2 * time.Second,
	}, store, q, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestTCPApprovedFlowViaSOCKS5DomainOverride(t *testing.T) {
	store := testStore(t)
	q := testQueue(t)
	hello := sniff.BuildClientHello("example.com")
	socksAddr, resCh := startSocksEcho(t, len(hello))
	rule, err := store.Add(rules.Rule{MatchType: rules.MatchDomainSuffix, Pattern: "example.com", Action: "exit-socks1"})
	if err != nil {
		t.Fatal(err)
	}
	g := newTestGate(t, store, q, map[string]string{"exit-socks1": socksAddr})

	client, gateSide := net.Pipe()
	defer client.Close()
	src := netip.MustParseAddrPort("192.0.2.10:40000")
	dst := netip.MustParseAddrPort("203.0.113.5:443")
	done := make(chan struct{})
	go func() {
		g.HandleTCP(gateSide, src, dst)
		close(done)
	}()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := client.Write(hello); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len(hello))
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatalf("echo read: %v", err)
	}
	if !bytes.Equal(echo, hello) {
		t.Fatal("peeked ClientHello was not replayed exactly")
	}
	// Bidirectional copy must carry post-peek application data.
	extra := []byte("h2-bidirectional-payload")
	if _, err := client.Write(extra); err != nil {
		t.Fatal(err)
	}
	back := make([]byte, len(extra))
	if _, err := io.ReadFull(client, back); err != nil {
		t.Fatalf("post-peek echo: %v", err)
	}
	if !bytes.Equal(back, extra) {
		t.Fatalf("post-peek echo = %q", back)
	}
	if n := g.Tracker().Count(); n != 1 {
		t.Fatalf("tracked conns = %d", n)
	}
	client.Close()
	<-done

	res := <-resCh
	if res.err != nil {
		t.Fatal(res.err)
	}
	if res.domain != "example.com" {
		t.Fatalf("socks domain = %q", res.domain)
	}
	if !bytes.Equal(res.first, hello) {
		t.Fatal("upstream saw different bytes than the peek")
	}
	if g.Tracker().Count() != 0 {
		t.Fatal("connection not untracked")
	}
	if q.Len() != 0 {
		t.Fatal("approved flow was queued")
	}
	_ = rule
}

func TestTCPUnmatchedEnqueuesSynchronouslyAndCloses(t *testing.T) {
	store := testStore(t)
	q := testQueue(t)
	hello := sniff.BuildClientHello("pending.example.com")
	g := newTestGate(t, store, q, nil)

	client, gateSide := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() {
		g.HandleTCP(gateSide, netip.MustParseAddrPort("192.0.2.20:41000"), netip.MustParseAddrPort("203.0.113.6:443"))
		close(done)
	}()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := client.Write(hello); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection was not closed after enqueue")
	}
	<-done
	items := q.Items()
	if len(items) != 1 {
		t.Fatalf("items = %+v", items)
	}
	it := items[0]
	if it.Host != "pending.example.com" || it.Attribution != string(sniff.AttrTLSSNI) || it.HitCount != 1 {
		t.Fatalf("item = %+v", it)
	}
	// The journal is written before the close, so the event is already durable.
	if n := journalLineCount(t, q.Path()); n != 1 {
		t.Fatalf("journal lines = %d", n)
	}
}

func TestTCPDenyClosesWithoutEnqueuing(t *testing.T) {
	store := testStore(t)
	q := testQueue(t)
	if _, err := store.Add(rules.Rule{MatchType: rules.MatchDomain, Pattern: "blocked.example.com", Action: rules.ActionDeny}); err != nil {
		t.Fatal(err)
	}
	hello := sniff.BuildClientHello("blocked.example.com")
	g := newTestGate(t, store, q, nil)
	client, gateSide := net.Pipe()
	done := make(chan struct{})
	go func() {
		g.HandleTCP(gateSide, netip.MustParseAddrPort("192.0.2.30:42000"), netip.MustParseAddrPort("203.0.113.7:443"))
		close(done)
	}()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	client.Write(hello)
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("denied connection was not closed")
	}
	<-done
	client.Close()
	if q.Len() != 0 {
		t.Fatalf("deny enqueued events: %+v", q.Items())
	}
}

func TestTCPRuleRevokeDropsActiveConnection(t *testing.T) {
	store := testStore(t)
	q := testQueue(t)
	hello := sniff.BuildClientHello("revoke.example.com")
	socksAddr, resCh := startSocksEcho(t, len(hello))
	rule, err := store.Add(rules.Rule{MatchType: rules.MatchDomain, Pattern: "revoke.example.com", Action: "exit-socks1"})
	if err != nil {
		t.Fatal(err)
	}
	g := newTestGate(t, store, q, map[string]string{"exit-socks1": socksAddr})
	var cbMu sync.Mutex
	store.SetOnRevoke(func(r rules.Rule) {
		cbMu.Lock()
		defer cbMu.Unlock()
		g.Tracker().CloseByRule(r.ID)
	})
	client, gateSide := net.Pipe()
	done := make(chan struct{})
	go func() {
		g.HandleTCP(gateSide, netip.MustParseAddrPort("192.0.2.40:43000"), netip.MustParseAddrPort("203.0.113.8:443"))
		close(done)
	}()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := client.Write(hello); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len(hello))
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatalf("echo: %v", err)
	}
	if g.Tracker().Count() != 1 {
		t.Fatal("flow not tracked")
	}
	if _, _, err := store.Remove(rule.ID); err != nil {
		t.Fatal(err)
	}
	if n := g.Tracker().Count(); n != 0 {
		t.Fatalf("tracker count after revoke = %d", n)
	}
	_ = client.SetDeadline(time.Now().Add(time.Second))
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("revoked connection still open")
	}
	client.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not return after revoke")
	}
	res := <-resCh
	if res.err != nil {
		t.Fatal(res.err)
	}
}

func TestTCPUnknownExitDoesNotFallBackToDirect(t *testing.T) {
	store := testStore(t)
	q := testQueue(t)
	if _, err := store.Add(rules.Rule{MatchType: rules.MatchDomain, Pattern: "nofallback.example.com", Action: "exit-missing"}); err != nil {
		t.Fatal(err)
	}
	hello := sniff.BuildClientHello("nofallback.example.com")
	// A direct dial would go to this listener; it must never be accepted.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- struct{}{}
			c.Close()
		}
	}()
	directPort := ln.Addr().(*net.TCPAddr).Port
	g := newTestGate(t, store, q, map[string]string{})
	client, gateSide := net.Pipe()
	done := make(chan struct{})
	go func() {
		g.HandleTCP(gateSide, netip.MustParseAddrPort("192.0.2.50:44000"), netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(directPort)))
		close(done)
	}()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	client.Write(hello)
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection with unknown exit stayed open")
	}
	<-done
	client.Close()
	select {
	case <-accepted:
		t.Fatal("direct fallback happened")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestTrackerCloseAllAndCloseByRule(t *testing.T) {
	tr := NewTracker()
	var mu sync.Mutex
	closed := map[string]int{}
	id1 := tr.Register(ConnInfo{RuleID: "r1", Proto: "tcp"}, func() {
		mu.Lock()
		closed["a"]++
		mu.Unlock()
	})
	id2 := tr.Register(ConnInfo{RuleID: "r2", Proto: "tcp"}, func() {
		mu.Lock()
		closed["b"]++
		mu.Unlock()
	})
	if tr.Count() != 2 {
		t.Fatalf("count = %d", tr.Count())
	}
	if n := tr.CloseByRule("r1"); n != 1 {
		t.Fatalf("closed %d", n)
	}
	mu.Lock()
	if closed["a"] != 1 || closed["b"] != 0 {
		t.Fatalf("closed = %v", closed)
	}
	mu.Unlock()
	if tr.Close(id2) != true || tr.Close(id2) != false {
		t.Fatal("Close idempotency broken")
	}
	if tr.CloseAll() != 0 {
		t.Fatal("CloseAll on empty tracker")
	}
	tr.Unregister(id1)
}

func TestSOCKS5UDPDatagramParsing(t *testing.T) {
	hdr := []byte{0, 0, 0, socksAtypDomain, 11}
	hdr = append(hdr, []byte("example.com")...)
	hdr = append(hdr, 0x01, 0xbb)
	want := []byte("quic-initial")
	raw := append(append([]byte{}, hdr...), want...)
	got, ok := ParseDatagram(raw)
	if !ok || !bytes.Equal(got, want) {
		t.Fatalf("payload = %q ok=%v", got, ok)
	}
	for _, bad := range [][]byte{{}, {0, 0, 0, 9}, {1, 2, 3, 4}} {
		if _, ok := ParseDatagram(bad); ok {
			t.Fatalf("bad datagram %x accepted", bad)
		}
	}
}

func TestDefaultDirectRoutesWithoutQueueing(t *testing.T) {
	store := testStore(t)
	q := testQueue(t)
	list, err := rules.LoadDefaultDirectFiles([]string{
		writeDirectList(t, "server=/apple.com/127.0.0.1#6053\nipset=/icloud.com/domain_direct4\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	hello := sniff.BuildClientHello("www.apple.com")
	echoAddr, gotCh := startEcho(t, len(hello))
	g := newTestGate(t, store, q, nil)
	g.SetDefaultDirect(list)

	client, gateSide := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() {
		g.HandleTCP(gateSide, netip.MustParseAddrPort("10.0.1.20:45000"), mustAddrPort(t, echoAddr))
		close(done)
	}()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := client.Write(hello); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len(hello))
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatalf("echo read: %v", err)
	}
	if !bytes.Equal(echo, hello) {
		t.Fatal("direct flow replayed different bytes")
	}
	if _, ok := <-gotCh; !ok {
		t.Fatal("WAN listener never saw the direct dial")
	}
	if q.Len() != 0 {
		t.Fatalf("default direct flow was queued: %+v", q.Items())
	}
	info := g.Tracker().List()
	if len(info) != 1 || info[0].Action != rules.ActionDirect {
		t.Fatalf("tracked conns = %+v", info)
	}
	client.Close()
	<-done
}

func TestExplicitRuleOverridesDefaultDirect(t *testing.T) {
	store := testStore(t)
	q := testQueue(t)
	list, err := rules.LoadDefaultDirectFiles([]string{
		writeDirectList(t, "DOMAIN-SUFFIX,apple.com\nserver=/icloud.com/127.0.0.1#6053\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	deny, err := store.Add(rules.Rule{MatchType: rules.MatchDomainSuffix, Pattern: "apple.com", Action: rules.ActionDeny})
	if err != nil {
		t.Fatal(err)
	}
	g := newTestGate(t, store, q, nil)
	g.SetDefaultDirect(list)

	// The explicit deny rule must win in the decision path.
	rule, ok := g.decide(rules.Request{Host: "www.apple.com", Proto: "tcp", DstPort: 443}, sniff.AttrIPOnly)
	if !ok || rule.Action != rules.ActionDeny || rule.ID != deny.ID {
		t.Fatalf("decide = %+v ok=%v", rule, ok)
	}
	// Without the explicit rule the list would route it directly.
	other, ok := g.decide(rules.Request{Host: "www.icloud.com", Proto: "tcp", DstPort: 443}, sniff.AttrIPOnly)
	if !ok || other.Action != rules.ActionDirect || other.Note != defaultDirectRuleNote {
		t.Fatalf("fallback decide = %+v ok=%v", other, ok)
	}
	unmatched, ok := g.decide(rules.Request{Host: "unknown.example.org", Proto: "tcp", DstPort: 443}, sniff.AttrIPOnly)
	if ok {
		t.Fatalf("unmatched host got rule %+v", unmatched)
	}

	// End to end: the deny rule closes the connection and nothing is queued.
	hello := sniff.BuildClientHello("www.apple.com")
	client, gateSide := net.Pipe()
	done := make(chan struct{})
	go func() {
		g.HandleTCP(gateSide, netip.MustParseAddrPort("10.0.1.30:46000"), netip.MustParseAddrPort("203.0.113.40:443"))
		close(done)
	}()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := client.Write(hello); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("deny rule did not close the connection")
	}
	<-done
	client.Close()
	if q.Len() != 0 {
		t.Fatalf("deny enqueued: %+v", q.Items())
	}
}

func TestDefaultDirectDoesNotBypassDoTDoQ(t *testing.T) {
	store := testStore(t)
	q := testQueue(t)
	list, err := rules.LoadDefaultDirectFiles([]string{
		writeDirectList(t, "server=/dns.alidns.com/127.0.0.1#6053\nserver=/dot.pub/127.0.0.1#6053\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	g := newTestGate(t, store, q, nil)
	g.SetDefaultDirect(list)

	// 853/tcp (DoT) and 853/udp (DoQ) must fall back to the approval queue even
	// though the domain is on the China direct list.
	for _, proto := range []string{"tcp", "udp"} {
		if rule, ok := g.decide(rules.Request{Host: "dns.alidns.com", DstPort: dotPort, Proto: proto}, sniff.AttrIPOnly); ok {
			t.Fatalf("%s/%d auto-allowed by default direct: %+v", proto, dotPort, rule)
		}
		if rule, ok := g.decide(rules.Request{Host: "dot.pub", DstPort: dotPort, Proto: proto}, sniff.AttrIPOnly); ok {
			t.Fatalf("%s/%d auto-allowed by default direct: %+v", proto, dotPort, rule)
		}
	}
	// Other ports on the same domain still go direct.
	if rule, ok := g.decide(rules.Request{Host: "dns.alidns.com", DstPort: 443, Proto: "tcp"}, sniff.AttrIPOnly); !ok || rule.Action != rules.ActionDirect {
		t.Fatalf("443 decide = %+v ok=%v", rule, ok)
	}

	// End to end: a DoT flow is journaled and dropped, not dialed.
	hello := sniff.BuildClientHello("dns.alidns.com")
	client, gateSide := net.Pipe()
	done := make(chan struct{})
	go func() {
		g.HandleTCP(gateSide, netip.MustParseAddrPort("10.0.1.41:47000"), netip.MustParseAddrPort("203.0.113.41:853"))
		close(done)
	}()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := client.Write(hello); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("DoT flow stayed open")
	}
	<-done
	client.Close()
	items := q.Items()
	if len(items) != 1 || items[0].DstPort != dotPort || items[0].Host != "dns.alidns.com" {
		t.Fatalf("queue = %+v", items)
	}

	// An explicit user rule on 853 is still honoured.
	if _, err := store.Add(rules.Rule{MatchType: rules.MatchDomain, Pattern: "dns.alidns.com", Action: "exit-default", DstPort: dotPort, Proto: "tcp"}); err != nil {
		t.Fatal(err)
	}
	if rule, ok := g.decide(rules.Request{Host: "dns.alidns.com", DstPort: dotPort, Proto: "tcp"}, sniff.AttrIPOnly); !ok || rule.Action != "exit-default" {
		t.Fatalf("explicit 853 rule = %+v ok=%v", rule, ok)
	}
}

// writeDirectList writes a dnsmasq-style list into a temp dir and returns its path.
func writeDirectList(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(testutil.TempDir(t), "direct.conf")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// startEcho listens on a random loopback port and echoes the first peekLen
// bytes, reporting whether a direct dial reached it.
func startEcho(t *testing.T, peekLen int) (string, <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan struct{}, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, peekLen)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return
		}
		_, _ = conn.Write(buf)
		got <- struct{}{}
		_, _ = io.Copy(io.Discard, conn)
	}()
	return ln.Addr().String(), got
}

func mustAddrPort(t *testing.T, addr string) netip.AddrPort {
	t.Helper()
	p, err := netip.ParseAddrPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func journalLineCount(t *testing.T, path string) int {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if len(line) > 0 {
			n++
		}
	}
	return n
}

func newGateWithOptions(t *testing.T, store *rules.Store, q *queue.Queue, opts Options) *Gate {
	t.Helper()
	opts.PeekTimeout = 300 * time.Millisecond
	opts.TCPPeekMax = 16384
	opts.DialTimeout = 2 * time.Second
	return New(opts, store, q, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// pureIPPayload is neither TLS nor HTTP: the gate sees no host name at all.
func pureIPPayload() []byte {
	return []byte{0x00, 0x00, 0x00, 0x02, 'p', 'i', 'n', 'g'}
}

func TestIPOnlyActionSocks5TCPWithoutExits(t *testing.T) {
	store := testStore(t)
	q := testQueue(t)
	payload := pureIPPayload()
	socksAddr, resCh := startSocksEcho(t, len(payload))
	action := "socks5://" + socksAddr
	g := newGateWithOptions(t, store, q, Options{IPOnlyAction: action, Exits: map[string]string{}})

	client, gateSide := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() {
		g.HandleTCP(gateSide, netip.MustParseAddrPort("192.0.2.60:48000"), netip.MustParseAddrPort("203.0.113.60:443"))
		close(done)
	}()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := client.Write(payload); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len(payload))
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatalf("echo: %v", err)
	}
	if !bytes.Equal(echo, payload) {
		t.Fatalf("echo = %q", echo)
	}
	conns := g.Tracker().List()
	if len(conns) != 1 || conns[0].Action != action || conns[0].Host != "" {
		t.Fatalf("tracked = %+v", conns)
	}
	if q.Len() != 0 {
		t.Fatalf("pure-IP flow was queued: %+v", q.Items())
	}
	client.Close()
	<-done
	res := <-resCh
	if res.err != nil {
		t.Fatal(res.err)
	}
	if !bytes.Equal(res.first, payload) {
		t.Fatalf("socks upstream saw %q", res.first)
	}
	if res.domain != "" {
		t.Fatalf("pure-IP flow sent a domain %q", res.domain)
	}
	if g.Tracker().Count() != 0 {
		t.Fatal("pure-IP connection not untracked")
	}
}

func TestIPOnlyActionDenyDropsWithoutQueue(t *testing.T) {
	store := testStore(t)
	q := testQueue(t)
	g := newGateWithOptions(t, store, q, Options{IPOnlyAction: rules.ActionDeny})
	client, gateSide := net.Pipe()
	done := make(chan struct{})
	go func() {
		g.HandleTCP(gateSide, netip.MustParseAddrPort("192.0.2.61:48100"), netip.MustParseAddrPort("203.0.113.61:443"))
		close(done)
	}()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := client.Write(pureIPPayload()); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("denied pure-IP flow stayed open")
	}
	<-done
	client.Close()
	if q.Len() != 0 {
		t.Fatalf("deny queued events: %+v", q.Items())
	}
	if g.Tracker().Count() != 0 {
		t.Fatal("denied flow was tracked")
	}
}

func TestExplicitIPRuleBeatsIPOnlyAction(t *testing.T) {
	store := testStore(t)
	q := testQueue(t)
	stored, err := store.Add(rules.Rule{MatchType: rules.MatchIPCIDR, Pattern: "203.0.113.62/32", Action: rules.ActionDeny})
	if err != nil {
		t.Fatal(err)
	}
	g := newGateWithOptions(t, store, q, Options{IPOnlyAction: "socks5://127.0.0.1:1"})
	rule, ok := g.decide(rules.Request{DstIP: netip.MustParseAddr("203.0.113.62"), DstPort: 443, Proto: "tcp"}, sniff.AttrIPOnly)
	if !ok || rule.ID != stored.ID || rule.Action != rules.ActionDeny {
		t.Fatalf("explicit ip_cidr rule did not win: %+v ok=%v", rule, ok)
	}
	// Unmatched pure-IP flows still use the default action.
	rule, ok = g.decide(rules.Request{DstIP: netip.MustParseAddr("203.0.113.63"), DstPort: 443, Proto: "tcp"}, sniff.AttrIPOnly)
	if !ok || rule.ID != ipOnlyRuleID || rule.Action != "socks5://127.0.0.1:1" {
		t.Fatalf("pure-IP default = %+v ok=%v", rule, ok)
	}
}

func TestIPOnlyActionEmptyKeepsStrictWhitelist(t *testing.T) {
	store := testStore(t)
	q := testQueue(t)
	g := newGateWithOptions(t, store, q, Options{})
	if rule, ok := g.decide(rules.Request{Host: "", DstIP: netip.MustParseAddr("203.0.113.64"), DstPort: 443}, sniff.AttrIPOnly); ok {
		t.Fatalf("empty ip_only_action decided %+v", rule)
	}
	client, gateSide := net.Pipe()
	done := make(chan struct{})
	go func() {
		g.HandleTCP(gateSide, netip.MustParseAddrPort("192.0.2.64:48200"), netip.MustParseAddrPort("203.0.113.64:443"))
		close(done)
	}()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	client.Write(pureIPPayload())
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("strict whitelist did not close the flow")
	}
	<-done
	client.Close()
	if items := q.Items(); len(items) != 1 || items[0].Host != "" || items[0].DstIP != "203.0.113.64" {
		t.Fatalf("queue = %+v", items)
	}
}

func TestHTTPIPHostUsesIPOnlyAction(t *testing.T) {
	store := testStore(t)
	q := testQueue(t)
	req := []byte("GET / HTTP/1.1\r\nHost: 198.51.100.30\r\nUser-Agent: probe\r\n\r\n")
	res := sniff.SniffTCP(req)
	if res.Host != "198.51.100.30" || res.Attribution != sniff.AttrIPOnly {
		t.Fatalf("sniff = %+v", res)
	}
	socksAddr, resCh := startSocksEcho(t, len(req))
	action := "socks5://" + socksAddr
	g := newGateWithOptions(t, store, q, Options{IPOnlyAction: action})

	rule, ok := g.decide(rules.Request{
		Host:    res.Host,
		DstIP:   netip.MustParseAddr("203.0.113.70"),
		DstPort: 80,
		Proto:   "tcp",
	}, sniff.AttrIPOnly)
	if !ok || rule.ID != ipOnlyRuleID || rule.Action != action {
		t.Fatalf("HTTP IP-literal Host did not use ip_only_action: %+v ok=%v", rule, ok)
	}

	client, gateSide := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() {
		g.HandleTCP(gateSide, netip.MustParseAddrPort("192.0.2.70:48300"), netip.MustParseAddrPort("203.0.113.70:80"))
		close(done)
	}()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := client.Write(req); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len(req))
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatalf("echo: %v", err)
	}
	if !bytes.Equal(echo, req) {
		t.Fatalf("echo = %q", echo)
	}
	if q.Len() != 0 {
		t.Fatalf("HTTP IP-literal flow was queued: %+v", q.Items())
	}
	conns := g.Tracker().List()
	if len(conns) != 1 || conns[0].Action != action || conns[0].Host != "198.51.100.30" {
		t.Fatalf("tracked = %+v", conns)
	}
	client.Close()
	<-done
	sres := <-resCh
	if sres.err != nil {
		t.Fatal(sres.err)
	}
	if !bytes.Equal(sres.first, req) {
		t.Fatalf("socks upstream saw %q", sres.first)
	}
	if sres.domain != "" {
		t.Fatalf("IP-literal flow sent a domain %q", sres.domain)
	}

	// An explicit ip_cidr rule still wins over ip_only_action.
	deny, err := store.Add(rules.Rule{MatchType: rules.MatchIPCIDR, Pattern: "203.0.113.70/32", Action: rules.ActionDeny})
	if err != nil {
		t.Fatal(err)
	}
	rule, ok = g.decide(rules.Request{Host: "198.51.100.30", DstIP: netip.MustParseAddr("203.0.113.70"), DstPort: 80, Proto: "tcp"}, sniff.AttrIPOnly)
	if !ok || rule.ID != deny.ID || rule.Action != rules.ActionDeny {
		t.Fatalf("explicit ip_cidr rule did not override: %+v ok=%v", rule, ok)
	}
}

func TestIsIPOnlyHost(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"", true},
		{"   ", true},
		{"198.51.100.30", true},
		{"[2001:db8::1]", true},
		{"2001:db8::1", true},
		{"example.com", false},
		{"198.51.100.30.example.com", false},
	}
	for _, c := range cases {
		if got := isIPOnlyHost(c.host); got != c.want {
			t.Fatalf("isIPOnlyHost(%q) = %v want %v", c.host, got, c.want)
		}
	}
}

// startSocksUDPRelay implements just enough RFC 1928 UDP ASSOCIATE: it answers
// the control handshake with its relay port and echoes one SOCKS5-wrapped
// datagram back to the sender.
func startSocksUDPRelay(t *testing.T) (string, <-chan socksResult) {
	t.Helper()
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { relay.Close() })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	relayPort := relay.LocalAddr().(*net.UDPAddr).Port
	ch := make(chan socksResult, 1)
	go func() {
		var res socksResult
		conn, err := ln.Accept()
		if err != nil {
			res.err = err
			ch <- res
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		var greeting [3]byte
		if _, err := io.ReadFull(conn, greeting[:]); err != nil {
			res.err = err
			ch <- res
			return
		}
		if _, err := conn.Write([]byte{5, 0}); err != nil {
			res.err = err
			ch <- res
			return
		}
		var hdr [4]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			res.err = err
			ch <- res
			return
		}
		switch hdr[3] {
		case socksAtypIPv4:
			if _, err := io.ReadFull(conn, make([]byte, 4)); err != nil {
				res.err = err
				ch <- res
				return
			}
		case socksAtypIPv6:
			if _, err := io.ReadFull(conn, make([]byte, 16)); err != nil {
				res.err = err
				ch <- res
				return
			}
		case socksAtypDomain:
			var l [1]byte
			if _, err := io.ReadFull(conn, l[:]); err != nil {
				res.err = err
				ch <- res
				return
			}
			if _, err := io.ReadFull(conn, make([]byte, l[0])); err != nil {
				res.err = err
				ch <- res
				return
			}
		default:
			res.err = errUnexpectedAtyp
			ch <- res
			return
		}
		if _, err := io.ReadFull(conn, make([]byte, 2)); err != nil {
			res.err = err
			ch <- res
			return
		}
		reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, byte(relayPort >> 8), byte(relayPort)}
		if _, err := conn.Write(reply); err != nil {
			res.err = err
			ch <- res
			return
		}
		_ = conn.SetDeadline(time.Time{})
		buf := make([]byte, 65535)
		n, from, err := relay.ReadFromUDP(buf)
		if err != nil {
			res.err = err
			ch <- res
			return
		}
		off := 4
		switch buf[3] {
		case socksAtypIPv4:
			off += 4
		case socksAtypIPv6:
			off += 16
		case socksAtypDomain:
			off += 1 + int(buf[off])
		default:
			res.err = errUnexpectedAtyp
			ch <- res
			return
		}
		off += 2
		if off > n {
			res.err = errUnexpectedAtyp
			ch <- res
			return
		}
		res.first = append([]byte(nil), buf[off:n]...)
		if _, err := relay.WriteToUDP(buf[:n], from); err != nil {
			res.err = err
			ch <- res
			return
		}
		ch <- res
		_, _ = io.Copy(io.Discard, conn)
	}()
	return ln.Addr().String(), ch
}

func TestIPOnlyActionSocks5UDPWithoutExits(t *testing.T) {
	store := testStore(t)
	q := testQueue(t)
	socksAddr, resCh := startSocksUDPRelay(t)
	action := "socks5://" + socksAddr
	g := newGateWithOptions(t, store, q, Options{IPOnlyAction: action, Exits: map[string]string{}})
	t.Cleanup(func() { g.udp.shutdown() })

	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	src := netip.MustParseAddrPort(client.LocalAddr().String())
	orig := netip.MustParseAddrPort("203.0.113.80:443")
	payload := []byte("ip-only-udp-datagram")
	g.HandleUDP(src, orig, payload)

	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := client.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("udp reply: %v", err)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("udp reply = %q", buf[:n])
	}
	if q.Len() != 0 {
		t.Fatalf("pure-IP UDP flow was queued: %+v", q.Items())
	}
	conns := g.Tracker().List()
	if len(conns) != 1 || conns[0].Proto != "udp" || conns[0].Action != action {
		t.Fatalf("tracked = %+v", conns)
	}
	select {
	case res := <-resCh:
		if res.err != nil {
			t.Fatal(res.err)
		}
		if !bytes.Equal(res.first, payload) {
			t.Fatalf("socks upstream payload = %q", res.first)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("relay never received the datagram")
	}
}

// stunBinding is a minimal RFC 5389 binding request: type, zero length, the
// magic cookie and a 12-byte transaction id.
func stunBinding() []byte {
	b := make([]byte, 20)
	b[0], b[1] = 0x00, 0x01
	binary.BigEndian.PutUint32(b[4:8], 0x2112A442)
	copy(b[8:20], []byte("0123456789ab"))
	return b
}

func TestDecidePriorityOrder(t *testing.T) {
	store := testStore(t)
	q := testQueue(t)
	list, err := rules.LoadDefaultDirectFiles([]string{
		writeDirectList(t, "server=/direct.example.com/127.0.0.1#6053\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	g := newGateWithOptions(t, store, q, Options{
		IPOnlyAction:    "exit-deny",
		STUNAction:      "exit-default",
		UnmatchedAction: "socks5://127.0.0.1:7898",
		Exits:           map[string]string{"exit-default": "127.0.0.1:7900"},
	})
	g.SetDefaultDirect(list)

	// 1. An explicit rule wins over stun_action and everything below it.
	stored, err := store.Add(rules.Rule{MatchType: rules.MatchIPCIDR, Pattern: "203.0.113.90/32", Action: rules.ActionDeny})
	if err != nil {
		t.Fatal(err)
	}
	rule, ok := g.decide(rules.Request{DstIP: netip.MustParseAddr("203.0.113.90"), DstPort: 3478, Proto: "udp"}, sniff.AttrSTUN)
	if !ok || rule.ID != stored.ID || rule.Action != rules.ActionDeny {
		t.Fatalf("explicit rule lost: %+v ok=%v", rule, ok)
	}

	// 2. STUN before pure IP.
	rule, ok = g.decide(rules.Request{DstIP: netip.MustParseAddr("203.0.113.91"), DstPort: 3478, Proto: "udp"}, sniff.AttrSTUN)
	if !ok || rule.ID != stunRuleID || rule.Action != "exit-default" || rule.Note != stunRuleNote {
		t.Fatalf("stun_action did not win: %+v ok=%v", rule, ok)
	}

	// 3. Pure IP before the default direct list and unmatched_action.
	rule, ok = g.decide(rules.Request{DstIP: netip.MustParseAddr("203.0.113.92"), DstPort: 443, Proto: "udp"}, sniff.AttrIPOnly)
	if !ok || rule.ID != ipOnlyRuleID || rule.Action != rules.ActionDeny {
		t.Fatalf("ip_only_action did not win: %+v ok=%v", rule, ok)
	}

	// 4. Default direct list before unmatched_action.
	rule, ok = g.decide(rules.Request{Host: "www.direct.example.com", DstPort: 443, Proto: "tcp"}, sniff.AttrTLSSNI)
	if !ok || rule.Action != rules.ActionDirect || rule.Note != defaultDirectRuleNote {
		t.Fatalf("default direct did not win: %+v ok=%v", rule, ok)
	}

	// 5. unmatched_action for the remaining named flows.
	rule, ok = g.decide(rules.Request{Host: "fresh.example.net", DstPort: 443, Proto: "tcp"}, sniff.AttrTLSSNI)
	if !ok || rule.ID != unmatchedRuleID || rule.Action != "socks5://127.0.0.1:7898" || !rule.OverridesDest() {
		t.Fatalf("unmatched_action rule = %+v ok=%v overrides=%v", rule, ok, rule.OverridesDest())
	}

	// 6. Strict whitelist still enqueues when unmatched_action is cleared.
	g.SetUnmatchedAction("")
	if rule, ok := g.decide(rules.Request{Host: "fresh.example.net", DstPort: 443, Proto: "tcp"}, sniff.AttrTLSSNI); ok {
		t.Fatalf("empty unmatched_action decided %+v", rule)
	}
}

func TestUnmatchedActionDialsDomainAndSkipsQueue(t *testing.T) {
	store := testStore(t)
	q := testQueue(t)
	hello := sniff.BuildClientHello("brand-new.example.org")
	socksAddr, resCh := startSocksEcho(t, len(hello))
	g := newGateWithOptions(t, store, q, Options{
		UnmatchedAction: "socks5://" + socksAddr,
		Exits:           map[string]string{},
	})

	client, gateSide := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() {
		g.HandleTCP(gateSide, netip.MustParseAddrPort("192.0.2.100:49000"), netip.MustParseAddrPort("203.0.113.100:443"))
		close(done)
	}()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := client.Write(hello); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len(hello))
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatalf("echo: %v", err)
	}
	if !bytes.Equal(echo, hello) {
		t.Fatal("bypass flow replayed different bytes")
	}
	conns := g.Tracker().List()
	if len(conns) != 1 || conns[0].RuleID != unmatchedRuleID || conns[0].Action != "socks5://"+socksAddr {
		t.Fatalf("tracked = %+v", conns)
	}
	if q.Len() != 0 {
		t.Fatalf("bypass flow was queued: %+v", q.Items())
	}
	client.Close()
	<-done
	res := <-resCh
	if res.err != nil {
		t.Fatal(res.err)
	}
	if res.domain != "brand-new.example.org" {
		t.Fatalf("socks domain = %q", res.domain)
	}
	if !bytes.Equal(res.first, hello) {
		t.Fatal("upstream saw different bytes")
	}
}

func TestUnmatchedActionExitDirectStillBlocksDoT(t *testing.T) {
	store := testStore(t)
	q := testQueue(t)
	g := newGateWithOptions(t, store, q, Options{UnmatchedAction: rules.ActionDirect, Exits: map[string]string{}})

	// 853/tcp (DoT) and 853/udp (DoQ) must keep going through the approval queue.
	if rule, ok := g.decide(rules.Request{Host: "dns.example.org", DstPort: dotPort, Proto: "tcp"}, sniff.AttrTLSSNI); ok {
		t.Fatalf("DoT auto-allowed by exit-direct: %+v", rule)
	}
	if rule, ok := g.decide(rules.Request{Host: "dns.example.org", DstPort: dotPort, Proto: "udp"}, sniff.AttrQUICSNI); ok {
		t.Fatalf("DoQ auto-allowed by exit-direct: %+v", rule)
	}
	// Any other port still goes direct, with the sniffed domain preserved.
	rule, ok := g.decide(rules.Request{Host: "dns.example.org", DstPort: 443, Proto: "tcp"}, sniff.AttrTLSSNI)
	if !ok || rule.Action != rules.ActionDirect {
		t.Fatalf("443 decide = %+v ok=%v", rule, ok)
	}

	// End to end: the DoT flow is journaled and dropped, not dialed.
	hello := sniff.BuildClientHello("dns.example.org")
	client, gateSide := net.Pipe()
	done := make(chan struct{})
	go func() {
		g.HandleTCP(gateSide, netip.MustParseAddrPort("192.0.2.101:49100"), netip.MustParseAddrPort("203.0.113.101:853"))
		close(done)
	}()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := client.Write(hello); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("DoT flow stayed open under unmatched_action=exit-direct")
	}
	<-done
	client.Close()
	items := q.Items()
	if len(items) != 1 || items[0].Host != "dns.example.org" || items[0].DstPort != dotPort {
		t.Fatalf("queue = %+v", items)
	}
}

func TestSTUNActionUDPDeny(t *testing.T) {
	store := testStore(t)
	q := testQueue(t)
	g := newGateWithOptions(t, store, q, Options{
		STUNAction:   rules.ActionDeny,
		IPOnlyAction: "socks5://127.0.0.1:7898",
	})
	t.Cleanup(func() { g.udp.shutdown() })

	src := netip.MustParseAddrPort("192.0.2.110:50000")
	orig := netip.MustParseAddrPort("203.0.113.110:3478")
	g.HandleUDP(src, orig, stunBinding())

	if q.Len() != 0 {
		t.Fatalf("blocked STUN datagram was queued: %+v", q.Items())
	}
	if g.Tracker().Count() != 0 {
		t.Fatalf("blocked STUN datagram was tracked: %+v", g.Tracker().List())
	}
	// Every WebRTC port is covered, including the ephemeral ones.
	for _, port := range []uint16{19302, 54321} {
		g.HandleUDP(src, netip.AddrPortFrom(orig.Addr(), port), stunBinding())
		if q.Len() != 0 || g.Tracker().Count() != 0 {
			t.Fatalf("port %d not blocked: queue=%d", port, q.Len())
		}
	}
}

func TestSTUNActionFallsBackToIPOnly(t *testing.T) {
	store := testStore(t)
	q := testQueue(t)
	g := newGateWithOptions(t, store, q, Options{IPOnlyAction: rules.ActionDeny})
	if rule, ok := g.decide(rules.Request{DstPort: 3478, Proto: "udp"}, sniff.AttrSTUN); !ok ||
		rule.ID != ipOnlyRuleID || rule.Action != rules.ActionDeny {
		t.Fatalf("STUN without stun_action = %+v ok=%v", rule, ok)
	}
	// With neither policy set the datagram still lands in the approval queue.
	strict := newGateWithOptions(t, store, q, Options{})
	strict.HandleUDP(netip.MustParseAddrPort("192.0.2.111:50100"), netip.MustParseAddrPort("203.0.113.111:19302"), stunBinding())
	items := q.Items()
	if len(items) != 1 || items[0].Attribution != string(sniff.AttrSTUN) || items[0].DstPort != 19302 {
		t.Fatalf("queue = %+v", items)
	}
}

func TestSTUNActionTCPViaExit(t *testing.T) {
	store := testStore(t)
	q := testQueue(t)
	payload := stunBinding()
	socksAddr, resCh := startSocksEcho(t, len(payload))
	g := newGateWithOptions(t, store, q, Options{
		STUNAction: "exit-socks1",
		Exits:      map[string]string{"exit-socks1": socksAddr},
	})

	client, gateSide := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() {
		g.HandleTCP(gateSide, netip.MustParseAddrPort("192.0.2.112:50200"), netip.MustParseAddrPort("203.0.113.112:3478"))
		close(done)
	}()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := client.Write(payload); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len(payload))
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatalf("echo: %v", err)
	}
	if !bytes.Equal(echo, payload) {
		t.Fatal("STUN flow was not replayed exactly")
	}
	conns := g.Tracker().List()
	if len(conns) != 1 || conns[0].RuleID != stunRuleID || conns[0].Action != "exit-socks1" {
		t.Fatalf("tracked = %+v", conns)
	}
	if q.Len() != 0 {
		t.Fatalf("STUN flow was queued: %+v", q.Items())
	}
	client.Close()
	<-done
	res := <-resCh
	if res.err != nil {
		t.Fatal(res.err)
	}
	if res.domain != "" {
		t.Fatalf("STUN flow sent a domain %q", res.domain)
	}
	if !bytes.Equal(res.first, payload) {
		t.Fatal("upstream saw different bytes")
	}
}

func TestExplicitIPRuleBeatsSTUNAction(t *testing.T) {
	store := testStore(t)
	q := testQueue(t)
	deny, err := store.Add(rules.Rule{MatchType: rules.MatchIPCIDR, Pattern: "203.0.113.113/32", Action: rules.ActionDeny})
	if err != nil {
		t.Fatal(err)
	}
	g := newGateWithOptions(t, store, q, Options{STUNAction: "socks5://127.0.0.1:7898"})
	rule, ok := g.decide(rules.Request{DstIP: netip.MustParseAddr("203.0.113.113"), DstPort: 3478, Proto: "udp"}, sniff.AttrSTUN)
	if !ok || rule.ID != deny.ID || rule.Action != rules.ActionDeny {
		t.Fatalf("explicit ip_cidr lost to stun_action: %+v ok=%v", rule, ok)
	}
	// A different address still follows stun_action.
	rule, ok = g.decide(rules.Request{DstIP: netip.MustParseAddr("203.0.113.114"), DstPort: 3478, Proto: "udp"}, sniff.AttrSTUN)
	if !ok || rule.ID != stunRuleID {
		t.Fatalf("stun_action = %+v ok=%v", rule, ok)
	}
}

package rules

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"sni-gate/pkg/testutil"
)

func mustAdd(t *testing.T, s *Store, r Rule) Rule {
	t.Helper()
	got, err := s.Add(r)
	if err != nil {
		t.Fatalf("add %+v: %v", r, err)
	}
	return got
}

func baseRule(match MatchType, pattern, action string) Rule {
	return Rule{MatchType: match, Pattern: pattern, Action: action}
}

func TestPriorityOrdering(t *testing.T) {
	s := NewStore(filepath.Join(testutil.TempDir(t), "state.json"))
	s.now = func() time.Time { return time.Unix(1_700_000_000, 0) }
	exact := mustAdd(t, s, baseRule(MatchDomain, "api.example.com", "exit-exact"))
	suffix := mustAdd(t, s, baseRule(MatchDomainSuffix, "example.com", "exit-suffix"))
	longer := mustAdd(t, s, baseRule(MatchDomainSuffix, "api.example.com", "exit-long"))
	stale := baseRule(MatchIPCIDR, "203.0.113.0/24", "exit-ip")
	stale.CreatedAt = 5
	ip := mustAdd(t, s, stale)
	deny := mustAdd(t, s, baseRule(MatchIPCIDR, "203.0.113.9/32", "exit-deny"))

	now := time.Unix(1_700_000_100, 0)
	req := Request{SrcIP: netip.MustParseAddr("198.51.100.7"), Host: "api.example.com", DstIP: netip.MustParseAddr("203.0.113.9"), DstPort: 443, Proto: "tcp", Now: now}

	// Deny with the narrowest prefix beats every allow rule.
	if r, ok := s.Match(req); !ok || r.ID != deny.ID {
		t.Fatalf("deny rule not selected: %+v ok=%v", r, ok)
	}
	if _, _, err := s.Remove(deny.ID); err != nil {
		t.Fatal(err)
	}
	// Exact domain beats suffix rules, including the equal-length suffix.
	if r, ok := s.Match(req); !ok || r.ID != exact.ID {
		t.Fatalf("exact domain not selected: %+v ok=%v", r, ok)
	}
	req.Host = "www.api.example.com"
	if r, ok := s.Match(req); !ok || r.ID != longer.ID {
		t.Fatalf("longest suffix not selected: %+v ok=%v", r, ok)
	}
	req.Host = ""
	if r, ok := s.Match(req); !ok || r.ID != ip.ID {
		t.Fatalf("ip rule not selected: %+v ok=%v", r, ok)
	}
	_ = suffix
	// No host: suffix rules cannot match.
	if _, ok := s.Match(Request{DstIP: netip.MustParseAddr("198.51.100.1"), Now: now}); ok {
		t.Fatal("unexpected match")
	}
}

func TestConstraintsAndNormalization(t *testing.T) {
	s := NewStore(filepath.Join(testutil.TempDir(t), "state.json"))
	s.now = func() time.Time { return time.Unix(1_700_000_000, 0) }
	r := mustAdd(t, s, Rule{
		MatchType: MatchDomainSuffix, Pattern: "Example.COM.", Action: "exit-default",
		DstPort: 8443, Proto: "udp", SrcCIDR: "192.0.2.0/24",
	})
	if r.Pattern != "example.com" || r.SrcCIDR != "192.0.2.0/24" {
		t.Fatalf("not normalized: %+v", r)
	}
	if !r.OverridesDest() {
		t.Fatal("domain rule should override destination by default")
	}
	base := Request{SrcIP: netip.MustParseAddr("192.0.2.5"), Host: "x.example.com", DstIP: netip.MustParseAddr("203.0.113.1"), DstPort: 8443, Proto: "udp", Now: time.Unix(1_700_000_001, 0)}
	if _, ok := s.Match(base); !ok {
		t.Fatal("constraints should match")
	}
	bad := base
	bad.DstPort = 443
	if _, ok := s.Match(bad); ok {
		t.Fatal("dst_port constraint ignored")
	}
	bad = base
	bad.SrcIP = netip.MustParseAddr("10.0.0.1")
	if _, ok := s.Match(bad); ok {
		t.Fatal("src_cidr constraint ignored")
	}
	bad = base
	bad.Proto = "tcp"
	if _, ok := s.Match(bad); ok {
		t.Fatal("proto constraint ignored")
	}
	if _, err := s.Add(baseRule("bogus", "x", "exit-deny")); err == nil {
		t.Fatal("invalid match type accepted")
	}
	if _, err := s.Add(baseRule(MatchDomain, "bad_host", "exit-deny")); err == nil {
		t.Fatal("invalid domain accepted")
	}
	if _, err := s.Add(baseRule(MatchIPCIDR, "10.0.0.0/33", "exit-deny")); err == nil {
		t.Fatal("invalid cidr accepted")
	}
	if _, err := s.Add(baseRule(MatchDomain, "ok.example", "../bad")); err == nil {
		t.Fatal("invalid action accepted")
	}
}

func TestPersistenceAndLoad(t *testing.T) {
	dir := testutil.TempDir(t)
	path := filepath.Join(dir, "nested", "state.json")
	s := NewStore(path)
	s.now = func() time.Time { return time.Unix(1_700_000_000, 0) }
	keep := mustAdd(t, s, baseRule(MatchDomain, "keep.example.com", "exit-default"))
	gone := mustAdd(t, s, baseRule(MatchDomainSuffix, "gone.example.com", "exit-deny"))
	if _, _, err := s.Remove(gone.ID); err != nil {
		t.Fatal(err)
	}

	loaded := NewStore(path)
	loaded.now = s.now
	if err := loaded.Load(); err != nil {
		t.Fatal(err)
	}
	if loaded.Count() != 1 {
		t.Fatalf("count = %d", loaded.Count())
	}
	got, ok := loaded.Get(keep.ID)
	if !ok || got.Pattern != "keep.example.com" {
		t.Fatalf("got %+v ok=%v", got, ok)
	}

	// Corrupt state must be surfaced, not silently reset.
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := NewStore(path).Load(); err == nil {
		t.Fatal("corrupt state loaded without error")
	}
}

func TestReaperRemovesAndRevokes(t *testing.T) {
	path := filepath.Join(testutil.TempDir(t), "state.json")
	s := NewStore(path)
	now := time.Unix(1_700_000_000, 0)
	s.now = func() time.Time { return now }
	var mu sync.Mutex
	var revoked []string
	s.SetOnRevoke(func(r Rule) {
		mu.Lock()
		revoked = append(revoked, r.ID)
		mu.Unlock()
	})
	ttl := baseRule(MatchDomain, "ttl.example.com", "exit-default")
	ttl.ExpiresAt = now.Unix() + 2
	added := mustAdd(t, s, ttl)
	permanent := mustAdd(t, s, baseRule(MatchDomain, "permanent.example.com", "exit-default"))

	now = now.Add(3 * time.Second)
	if got := s.Reap(now); len(got) != 1 || got[0].ID != added.ID {
		t.Fatalf("reaped = %+v", got)
	}
	if s.Count() != 1 {
		t.Fatalf("count = %d", s.Count())
	}
	mu.Lock()
	if len(revoked) != 1 || revoked[0] != added.ID {
		t.Fatalf("revoked = %v", revoked)
	}
	mu.Unlock()

	reloaded := NewStore(path)
	reloaded.now = func() time.Time { return now }
	if err := reloaded.Load(); err != nil {
		t.Fatal(err)
	}
	if _, ok := reloaded.Get(permanent.ID); !ok {
		t.Fatal("permanent rule lost")
	}
	if _, ok := reloaded.Get(added.ID); ok {
		t.Fatal("reaped rule still persisted")
	}

	s.StartReaper(10 * time.Millisecond)
	s.StartReaper(10 * time.Millisecond) // idempotent
	s.StopReaper()
	s.StopReaper()
}

func TestClearRemovesEveryRuleAndRevokes(t *testing.T) {
	path := filepath.Join(testutil.TempDir(t), "state.json")
	s := NewStore(path)
	s.now = func() time.Time { return time.Unix(1_700_000_000, 0) }
	var mu sync.Mutex
	var revoked []string
	s.SetOnRevoke(func(r Rule) {
		mu.Lock()
		revoked = append(revoked, r.ID)
		mu.Unlock()
	})
	deny := mustAdd(t, s, baseRule(MatchIPCIDR, "203.0.113.9/32", "exit-deny"))
	first := mustAdd(t, s, baseRule(MatchDomain, "a.example.com", "exit-default"))
	second := mustAdd(t, s, baseRule(MatchDomainSuffix, "example.jp", "tokyo-res"))

	removed, err := s.Clear()
	if err != nil {
		t.Fatalf("clear: %v", err)
	}
	if len(removed) != 3 {
		t.Fatalf("removed = %+v", removed)
	}
	want := []string{deny.ID, first.ID, second.ID}
	sort.Strings(want)
	ids := make([]string, 0, len(removed))
	for _, r := range removed {
		ids = append(ids, r.ID)
	}
	sort.Strings(ids)
	for i := range want {
		if ids[i] != want[i] {
			t.Fatalf("removed ids = %v want %v", ids, want)
		}
	}
	if s.Count() != 0 || len(s.List()) != 0 {
		t.Fatalf("store not empty: count=%d list=%+v", s.Count(), s.List())
	}

	// onRevoke runs once per rule, in ID order.
	mu.Lock()
	got := append([]string(nil), revoked...)
	mu.Unlock()
	if len(got) != len(want) {
		t.Fatalf("revoked = %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("revoked = %v want %v (deterministic ID order)", got, want)
		}
	}

	// The empty state is on disk, so a fresh store loads nothing.
	reloaded := NewStore(path)
	reloaded.now = s.now
	if err := reloaded.Load(); err != nil {
		t.Fatal(err)
	}
	if reloaded.Count() != 0 {
		t.Fatalf("reloaded count = %d", reloaded.Count())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc stateDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Rules) != 0 {
		t.Fatalf("persisted rules = %+v", doc.Rules)
	}
}

func TestClearOnEmptyStoreIsNoop(t *testing.T) {
	path := filepath.Join(testutil.TempDir(t), "state.json")
	s := NewStore(path)
	var mu sync.Mutex
	calls := 0
	s.SetOnRevoke(func(Rule) {
		mu.Lock()
		calls++
		mu.Unlock()
	})
	removed, err := s.Clear()
	if err != nil {
		t.Fatalf("clear empty store: %v", err)
	}
	if len(removed) != 0 {
		t.Fatalf("removed = %+v", removed)
	}
	mu.Lock()
	gotCalls := calls
	mu.Unlock()
	if gotCalls != 0 {
		t.Fatalf("onRevoke fired %d times on an empty store", gotCalls)
	}
	// Nothing to persist: the state file must not appear.
	if _, err := os.Stat(path); err == nil {
		t.Fatal("clear on an empty store wrote the state file")
	}
	if s.Count() != 0 {
		t.Fatalf("count = %d", s.Count())
	}
}

func TestIsDoHProtection(t *testing.T) {
	const dohNote = "防 DoH 绕过路由器 DNS"
	cases := []struct {
		name string
		rule Rule
		want bool
	}{
		// The router's live DoH baseline, as written by the admin screens.
		{"alidns", Rule{MatchType: MatchDomain, Pattern: "dns.alidns.com", Action: ActionDeny, Note: dohNote}, true},
		{"doh.pub", Rule{MatchType: MatchDomain, Pattern: "doh.pub", Action: ActionDeny, Note: dohNote}, true},
		{"dns.pub", Rule{MatchType: MatchDomain, Pattern: "dns.pub", Action: ActionDeny, Note: dohNote}, true},
		{"dot.pub", Rule{MatchType: MatchDomain, Pattern: "dot.pub", Action: ActionDeny, Note: dohNote}, true},
		{"doh.360", Rule{MatchType: MatchDomain, Pattern: "doh.360.cn", Action: ActionDeny, Note: dohNote}, true},
		{"dot.360", Rule{MatchType: MatchDomain, Pattern: "dot.360.cn", Action: ActionDeny, Note: dohNote}, true},
		{"quad9", Rule{MatchType: MatchDomain, Pattern: "dns.quad9.net", Action: ActionDeny, Note: dohNote}, true},
		{"dns.google", Rule{MatchType: MatchDomain, Pattern: "dns.google", Action: ActionDeny, Note: dohNote}, true},
		{"cloudflare", Rule{MatchType: MatchDomain, Pattern: "cloudflare-dns.com", Action: ActionDeny, Note: dohNote}, true},
		{"mozilla cloudflare", Rule{MatchType: MatchDomain, Pattern: "mozilla.cloudflare-dns.com", Action: ActionDeny, Note: dohNote}, true},
		{"dns.sb", Rule{MatchType: MatchDomain, Pattern: "doh.dns.sb", Action: ActionDeny, Note: dohNote}, true},
		{"nextdns", Rule{MatchType: MatchDomain, Pattern: "dns.nextdns.io", Action: ActionDeny, Note: dohNote}, true},
		// Pattern-only recognition: suffix/wildcard forms, casing and the
		// "doh." prefix all count even without a note.
		{"suffix well-known", Rule{MatchType: MatchDomainSuffix, Pattern: "doh.pub", Action: ActionDeny}, true},
		{"wildcard well-known", Rule{MatchType: MatchDomainWildcard, Pattern: "*.dns.google", Action: ActionDeny}, true},
		{"uppercase pattern", Rule{MatchType: MatchDomain, Pattern: "DoH.360.CN", Action: ActionDeny}, true},
		{"doh prefix", Rule{MatchType: MatchDomain, Pattern: "doh.example.com", Action: ActionDeny}, true},
		{"doh prefix suffix", Rule{MatchType: MatchDomainSuffix, Pattern: "doh.example.com", Action: ActionDeny}, true},
		{"custom note", Rule{MatchType: MatchDomain, Pattern: "block.example.net", Action: ActionDeny, Note: "自定义 DoH 阻断"}, true},
		{"custom note lowercase", Rule{MatchType: MatchDomain, Pattern: "block.example.net", Action: ActionDeny, Note: "custom doh block"}, true},
		// Non-DoH exit-deny rules stay clearable.
		{"non-doh deny", Rule{MatchType: MatchDomain, Pattern: "ads.example.com", Action: ActionDeny, Note: "广告"}, false},
		{"non-doh deny no note", Rule{MatchType: MatchDomainSuffix, Pattern: "tracker.example", Action: ActionDeny}, false},
		// An explicitly DoH-marked IP block protects the resolver by address:
		// e.g. blocking 1.1.1.1/32 to cut Cloudflare DoH off.
		{"cidr doh note", Rule{MatchType: MatchIPCIDR, Pattern: "1.1.1.1/32", Action: ActionDeny, Note: dohNote}, true},
		{"cidr deny no note", Rule{MatchType: MatchIPCIDR, Pattern: "203.0.113.0/24", Action: ActionDeny}, false},
		{"cidr plain note", Rule{MatchType: MatchIPCIDR, Pattern: "203.0.113.0/24", Action: ActionDeny, Note: "测试屏蔽"}, false},
		// A deny is required, even for a well-known resolver or a DoH note.
		{"resolver routed elsewhere", Rule{MatchType: MatchDomainSuffix, Pattern: "surfsharkdns.com", Action: "tokyo-res"}, false},
		{"well-known resolver allowed", Rule{MatchType: MatchDomain, Pattern: "dns.google", Action: "exit-default", Note: dohNote}, false},
		{"direct", Rule{MatchType: MatchDomain, Pattern: "doh.pub", Action: ActionDirect}, false},
	}
	for _, c := range cases {
		if got := IsDoHProtection(c.rule); got != c.want {
			t.Fatalf("%s: IsDoHProtection(%+v) = %v want %v", c.name, c.rule, got, c.want)
		}
	}
}

func TestClearExceptKeepsDoHProtection(t *testing.T) {
	path := filepath.Join(testutil.TempDir(t), "state.json")
	s := NewStore(path)
	s.now = func() time.Time { return time.Unix(1_700_000_000, 0) }
	var mu sync.Mutex
	var revoked []string
	s.SetOnRevoke(func(r Rule) {
		mu.Lock()
		revoked = append(revoked, r.ID)
		mu.Unlock()
	})
	const dohNote = "防 DoH 绕过路由器 DNS"
	ali := mustAdd(t, s, Rule{MatchType: MatchDomain, Pattern: "dns.alidns.com", Action: ActionDeny, Note: dohNote})
	google := mustAdd(t, s, Rule{MatchType: MatchDomain, Pattern: "dns.google", Action: ActionDeny, Note: dohNote})
	noted := mustAdd(t, s, Rule{MatchType: MatchDomainSuffix, Pattern: "custom.dns.example", Action: ActionDeny, Note: "自定义 DoH 阻断"})
	ads := mustAdd(t, s, Rule{MatchType: MatchDomain, Pattern: "ads.example.com", Action: ActionDeny})
	normal := mustAdd(t, s, Rule{MatchType: MatchDomainSuffix, Pattern: "example.jp", Action: "tokyo-res"})

	removed, err := s.ClearExcept(IsDoHProtection)
	if err != nil {
		t.Fatalf("clear except: %v", err)
	}
	wantRemoved := []string{ads.ID, normal.ID}
	sort.Strings(wantRemoved)
	gotRemoved := make([]string, 0, len(removed))
	for _, r := range removed {
		gotRemoved = append(gotRemoved, r.ID)
	}
	sort.Strings(gotRemoved)
	if len(gotRemoved) != len(wantRemoved) {
		t.Fatalf("removed = %+v want %v", removed, wantRemoved)
	}
	for i := range wantRemoved {
		if gotRemoved[i] != wantRemoved[i] {
			t.Fatalf("removed ids = %v want %v", gotRemoved, wantRemoved)
		}
	}

	// DoH rules survive in memory; the others are gone.
	for _, keep := range []Rule{ali, google, noted} {
		if _, ok := s.Get(keep.ID); !ok {
			t.Fatalf("DoH rule %s was removed", keep.Pattern)
		}
	}
	for _, gone := range []Rule{ads, normal} {
		if _, ok := s.Get(gone.ID); ok {
			t.Fatalf("rule %s survived the clear", gone.Pattern)
		}
	}
	if s.Count() != 3 {
		t.Fatalf("count = %d want 3", s.Count())
	}

	// onRevoke fires only for the removed rules, in ID order.
	mu.Lock()
	got := append([]string(nil), revoked...)
	mu.Unlock()
	if len(got) != len(wantRemoved) {
		t.Fatalf("revoked = %v want %v", got, wantRemoved)
	}
	for i := range wantRemoved {
		if got[i] != wantRemoved[i] {
			t.Fatalf("revoked = %v want %v (deterministic ID order)", got, wantRemoved)
		}
	}

	// The reduced state is on disk and survives a reload.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc stateDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Rules) != 3 {
		t.Fatalf("persisted rules = %+v", doc.Rules)
	}
	reloaded := NewStore(path)
	reloaded.now = s.now
	if err := reloaded.Load(); err != nil {
		t.Fatal(err)
	}
	if reloaded.Count() != 3 {
		t.Fatalf("reloaded count = %d", reloaded.Count())
	}
	for _, keep := range []Rule{ali, google, noted} {
		if _, ok := reloaded.Get(keep.ID); !ok {
			t.Fatalf("DoH rule %s lost across reload", keep.Pattern)
		}
	}
	for _, gone := range []Rule{ads, normal} {
		if _, ok := reloaded.Get(gone.ID); ok {
			t.Fatalf("rule %s still persisted", gone.Pattern)
		}
	}

	// Only DoH rules remain: the second clear is a no-op and writes nothing.
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	removed, err = s.ClearExcept(IsDoHProtection)
	if err != nil {
		t.Fatalf("second clear except: %v", err)
	}
	if len(removed) != 0 {
		t.Fatalf("second clear removed %+v", removed)
	}
	mu.Lock()
	gotCalls := len(revoked)
	mu.Unlock()
	if gotCalls != len(wantRemoved) {
		t.Fatalf("onRevoke fired again: %d calls", gotCalls)
	}
	if s.Count() != 3 {
		t.Fatalf("count after second clear = %d", s.Count())
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !after.ModTime().Equal(before.ModTime()) || after.Size() != before.Size() {
		t.Fatalf("no-op clear rewrote the state file: %v/%d -> %v/%d",
			before.ModTime(), before.Size(), after.ModTime(), after.Size())
	}
}

func TestExportFilesAndSync(t *testing.T) {
	dir := testutil.TempDir(t)
	var mu sync.Mutex
	providers := map[string]int{}
	lie := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer s3cret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/providers/rules/"):
			action := strings.TrimPrefix(r.URL.Path, "/providers/rules/")
			var body struct {
				Path string `json:"path"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			raw, err := os.ReadFile(body.Path)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			count := 0
			if len(raw) > 0 {
				count = len(strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n"))
			}
			mu.Lock()
			providers[action] = count
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/providers/rules":
			mu.Lock()
			out := map[string]map[string]any{}
			for a, c := range providers {
				if lie && a == "exit-default" {
					c = 99
				}
				out[a] = map[string]any{"ruleCount": c}
			}
			mu.Unlock()
			json.NewEncoder(w).Encode(out)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	secretPath := filepath.Join(dir, "secret")
	if err := os.WriteFile(secretPath, []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rulesDir := filepath.Join(dir, "rules")
	exp, err := NewExporter(rulesDir, srv.URL, secretPath, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	exp.KnownActions = []string{"exit-deny", "exit-default", "exit-direct", "tokyo-res"}
	now := time.Unix(1_700_000_000, 0)
	list := []Rule{
		{MatchType: MatchDomain, Pattern: "a.example.com", Action: "exit-default", ExpiresAt: 0},
		{MatchType: MatchDomain, Pattern: "dns.alidns.com", Action: "exit-deny", CreatedAt: 1},
		{MatchType: MatchDomain, Pattern: "doh.pub", Action: "exit-deny", CreatedAt: 2},
		{MatchType: MatchIPCIDR, Pattern: "203.0.113.0/24", Action: "exit-deny", CreatedAt: 3},
		{MatchType: MatchDomainSuffix, Pattern: "example.jp", Action: "tokyo-res", CreatedAt: 4},
		{MatchType: MatchIPCIDR, Pattern: "198.51.100.0/24", Action: "tokyo-res", CreatedAt: 5},
		{MatchType: MatchDomain, Pattern: "expiring.example.com", Action: "exit-default", ExpiresAt: now.Unix() + 60},
		{MatchType: MatchDomain, Pattern: "expired.example.com", Action: "exit-default", ExpiresAt: now.Unix() - 60},
	}
	res, err := exp.Export(list, now, false)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Verified || res.Total != 3 || res.Files["exit-deny"] != 0 || res.ProviderCounts["exit-deny"] != 0 ||
		res.Files["exit-default"] != 1 || res.Files["tokyo-res"] != 2 || res.Files["exit-direct"] != 0 {
		t.Fatalf("result = %+v", res)
	}
	deny, err := os.ReadFile(filepath.Join(rulesDir, "exit-deny.txt"))
	if err != nil || len(deny) != 0 {
		t.Fatalf("deny file must be empty: %q err=%v", deny, err)
	}
	tokyo, err := os.ReadFile(filepath.Join(rulesDir, "tokyo-res.txt"))
	if err != nil {
		t.Fatal(err)
	}
	wantTokyo := "DOMAIN-SUFFIX,example.jp\nIP-CIDR,198.51.100.0/24,no-resolve\n"
	if string(tokyo) != wantTokyo {
		t.Fatalf("tokyo-res file = %q", tokyo)
	}
	perm, err := os.ReadFile(filepath.Join(rulesDir, "exit-default.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(perm) != "DOMAIN,a.example.com\n" {
		t.Fatalf("default file = %q", perm)
	}
	empty, err := os.ReadFile(filepath.Join(rulesDir, "exit-direct.txt"))
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty provider = %q err=%v", empty, err)
	}

	res, err = exp.Export(list, now, true)
	if err != nil {
		t.Fatal(err)
	}
	if res.Total != 4 || res.Files["exit-default"] != 2 || res.Files["exit-deny"] != 0 {
		t.Fatalf("include expiring result = %+v", res)
	}

	// Verification mismatch must fail loudly.
	mu.Lock()
	lie = true
	mu.Unlock()
	if _, err := exp.Export(list, now, false); err == nil || !strings.Contains(err.Error(), "verification failed") {
		t.Fatalf("mismatch error = %v", err)
	}
}

func TestExportReadsMihomoProvidersEnvelope(t *testing.T) {
	dir := testutil.TempDir(t)
	var mu sync.Mutex
	providers := map[string]int{}
	lie := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer s3cret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/providers/rules/"):
			action := strings.TrimPrefix(r.URL.Path, "/providers/rules/")
			var body struct {
				Path string `json:"path"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			raw, err := os.ReadFile(body.Path)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			count := 0
			if len(raw) > 0 {
				count = len(strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n"))
			}
			mu.Lock()
			providers[action] = count
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/providers/rules":
			// Real Mihomo shape: the provider map sits behind "providers" and
			// every entry carries more than ruleCount.
			mu.Lock()
			out := struct {
				Providers map[string]map[string]any `json:"providers"`
			}{Providers: map[string]map[string]any{}}
			for a, c := range providers {
				if lie && a == "exit-default" {
					c = 99
				}
				out.Providers[a] = map[string]any{
					"name":        a,
					"type":        "inline",
					"vehicleType": "HTTP",
					"behavior":    "domain",
					"ruleCount":   c,
					"updatedAt":   "2026-01-01T00:00:00Z",
				}
			}
			mu.Unlock()
			json.NewEncoder(w).Encode(out)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	secretPath := filepath.Join(dir, "secret")
	if err := os.WriteFile(secretPath, []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	exp, err := NewExporter(filepath.Join(dir, "rules"), srv.URL, secretPath, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	exp.KnownActions = []string{"exit-default", "exit-deny"}
	now := time.Unix(1_700_000_000, 0)
	list := []Rule{
		{MatchType: MatchDomainSuffix, Pattern: "example.com", Action: "exit-default"},
		{MatchType: MatchIPCIDR, Pattern: "203.0.113.0/24", Action: "exit-deny"},
		{MatchType: MatchDomain, Pattern: "blocked.example.com", Action: "exit-deny"},
	}
	res, err := exp.Export(list, now, false)
	if err != nil {
		t.Fatalf("wrapped providers payload rejected: %v", err)
	}
	if !res.Verified || res.Files["exit-default"] != 1 || res.Files["exit-deny"] != 0 ||
		res.ProviderCounts["exit-default"] != 1 || res.ProviderCounts["exit-deny"] != 0 {
		t.Fatalf("result = %+v", res)
	}
	mu.Lock()
	lie = true
	mu.Unlock()
	if _, err := exp.Export(list, now, false); err == nil || !strings.Contains(err.Error(), "verification failed") {
		t.Fatalf("mismatch error = %v", err)
	}
}

func TestDecodeProviderCountsShapes(t *testing.T) {
	cases := []struct {
		name string
		body string
		want map[string]int
	}{
		{
			name: "mihomo envelope",
			body: `{"providers":{"exit-default":{"ruleCount":1,"type":"inline"},"exit-deny":{"ruleCount":3}}}`,
			want: map[string]int{"exit-default": 1, "exit-deny": 3},
		},
		{
			name: "flat map",
			body: `{"exit-default":{"ruleCount":2}}`,
			want: map[string]int{"exit-default": 2},
		},
		{
			name: "flat provider literally named providers",
			body: `{"providers":{"ruleCount":4}}`,
			want: map[string]int{"providers": 4},
		},
	}
	for _, c := range cases {
		got, err := decodeProviderCounts([]byte(c.body))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if len(got) != len(c.want) {
			t.Fatalf("%s: got %v want %v", c.name, got, c.want)
		}
		for k, v := range c.want {
			if got[k] != v {
				t.Fatalf("%s: got %v want %v", c.name, got, c.want)
			}
		}
	}
}

func TestExporterRequiresSecretWhenAPI(t *testing.T) {
	if _, err := NewExporter(testutil.TempDir(t), "http://127.0.0.1:9092", filepath.Join(testutil.TempDir(t), "missing"), time.Second); err == nil {
		t.Fatal("missing secret accepted")
	}
	exp, err := NewExporter(testutil.TempDir(t), "", "", time.Second)
	if err != nil || exp.API != "" {
		t.Fatalf("offline exporter: %v %+v", err, exp)
	}
}

func TestDomainWildcardNormalizeAndMatch(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	r := Rule{MatchType: MatchDomainWildcard, Pattern: "  *.TAILSCALE.COM.  ", Action: "exit-default"}
	if err := r.Normalize(now); err != nil {
		t.Fatal(err)
	}
	if r.Pattern != "*.tailscale.com" {
		t.Fatalf("pattern = %q", r.Pattern)
	}
	if !r.OverridesDest() {
		t.Fatal("wildcard rules should override the destination by default")
	}

	cases := []struct {
		pattern string
		host    string
		want    bool
	}{
		{"*.tailscale.com", "derp7h.tailscale.com", true},
		{"*.tailscale.com", "a.b.tailscale.com", true},
		{"*.tailscale.com", "tailscale.com", false},
		{"*.tailscale.com", "xtailscale.com", false},
		{"derp*.tailscale.com", "derp26c.tailscale.com", true},
		{"derp*.tailscale.com", "derp.tailscale.com", true}, // '*' matches empty
		{"derp*.tailscale.com", "xderp.tailscale.com", false},
		{"a.?.c.com", "a.b.c.com", true},
		{"a.?.c.com", "a.bb.c.com", false},
		{"*.example.com", "www.example.com", true},
		{"*.example.com", "example.com", false},
		{"*google*", "www.google.com", true},
		{"*google*", "example.org", false},
	}
	for _, c := range cases {
		rule := Rule{MatchType: MatchDomainWildcard, Pattern: c.pattern, Action: "exit-default"}
		got := rule.Matches(Request{Host: c.host, DstPort: 443, Proto: "tcp", Now: now})
		if got != c.want {
			t.Fatalf("%q matches %q = %v want %v", c.pattern, c.host, got, c.want)
		}
	}
	// Pure IP flows carry no host and must never match a wildcard.
	if (Rule{MatchType: MatchDomainWildcard, Pattern: "*", Action: "exit-default"}).Matches(Request{Now: now}) {
		t.Fatal("wildcard matched an empty host")
	}

	bad := []string{"", ".", ".example.com", "a..b", "a/b", "has space", "10.0.0.1", "no_dot", "bad_host"}
	for _, p := range bad {
		badRule := Rule{MatchType: MatchDomainWildcard, Pattern: p, Action: "exit-default"}
		if err := badRule.Normalize(now); err == nil {
			t.Fatalf("pattern %q accepted", p)
		}
	}
	tooLong := strings.Repeat("a", 250) + "*.com"
	longRule := Rule{MatchType: MatchDomainWildcard, Pattern: tooLong, Action: "exit-default"}
	if err := longRule.Normalize(now); err == nil {
		t.Fatal("oversized wildcard accepted")
	}
}

func TestDomainWildcardPriority(t *testing.T) {
	s := NewStore(filepath.Join(testutil.TempDir(t), "state.json"))
	s.now = func() time.Time { return time.Unix(1_700_000_000, 0) }
	ip := mustAdd(t, s, baseRule(MatchIPCIDR, "203.0.113.0/24", "exit-ip"))
	suffix := mustAdd(t, s, baseRule(MatchDomainSuffix, "tailscale.com", "exit-suffix"))
	generic := mustAdd(t, s, baseRule(MatchDomainWildcard, "*.tailscale.com", "exit-glob"))
	specific := mustAdd(t, s, baseRule(MatchDomainWildcard, "derp*.tailscale.com", "exit-derp"))
	exact := mustAdd(t, s, baseRule(MatchDomain, "derp7h.tailscale.com", "exit-exact"))
	deny := mustAdd(t, s, baseRule(MatchIPCIDR, "203.0.113.9/32", "exit-deny"))

	req := Request{
		SrcIP: netip.MustParseAddr("198.51.100.7"), Host: "derp7h.tailscale.com",
		DstIP: netip.MustParseAddr("203.0.113.9"), DstPort: 443, Proto: "tcp",
	}
	if r, ok := s.Match(req); !ok || r.ID != deny.ID {
		t.Fatalf("deny rule not first: %+v ok=%v", r, ok)
	}
	if _, _, err := s.Remove(deny.ID); err != nil {
		t.Fatal(err)
	}
	if r, ok := s.Match(req); !ok || r.ID != exact.ID {
		t.Fatalf("domain should beat wildcard: %+v", r)
	}
	if _, _, err := s.Remove(exact.ID); err != nil {
		t.Fatal(err)
	}
	if r, ok := s.Match(req); !ok || r.ID != specific.ID {
		t.Fatalf("more literal wildcard should win: %+v", r)
	}
	if _, _, err := s.Remove(specific.ID); err != nil {
		t.Fatal(err)
	}
	if r, ok := s.Match(req); !ok || r.ID != generic.ID {
		t.Fatalf("wildcard should beat suffix and ip: %+v", r)
	}
	if _, _, err := s.Remove(generic.ID); err != nil {
		t.Fatal(err)
	}
	if r, ok := s.Match(req); !ok || r.ID != suffix.ID {
		t.Fatalf("suffix should beat ip: %+v", r)
	}
	_ = ip
}

func TestWildcardExportAsMihomoRules(t *testing.T) {
	got := string(renderRules([]Rule{
		{MatchType: MatchDomainWildcard, Pattern: "*.example.com"},
		{MatchType: MatchDomainWildcard, Pattern: "derp*.tailscale.com"},
		{MatchType: MatchDomainWildcard, Pattern: "a.?.c.com"},
		{MatchType: MatchDomainWildcard, Pattern: "*.tailscale.com"},
	}))
	want := "DOMAIN-SUFFIX,example.com\nDOMAIN-SUFFIX,tailscale.com\nDOMAIN-WILDCARD,a.?.c.com\nDOMAIN-WILDCARD,derp*.tailscale.com\n"
	if got != want {
		t.Fatalf("export = %q want %q", got, want)
	}
	// Non-suffix globs, including a bare '*' with no dot, stay native wildcards.
	if line := string(renderRules([]Rule{{MatchType: MatchDomainWildcard, Pattern: "*google*"}})); line != "DOMAIN-WILDCARD,*google*\n" {
		t.Fatalf("catch-all export = %q", line)
	}
}

func TestExportSkipsExitDenyWhileStoreMatches(t *testing.T) {
	dir := testutil.TempDir(t)
	now := time.Unix(1_700_000_000, 0)
	s := NewStore(filepath.Join(dir, "state.json"))
	s.now = func() time.Time { return now }

	aliDeny := mustAdd(t, s, baseRule(MatchDomain, "dns.alidns.com", ActionDeny))
	dohDeny := mustAdd(t, s, baseRule(MatchDomainSuffix, "doh.pub", ActionDeny))
	ttlDeny := baseRule(MatchDomain, "dns.google", ActionDeny)
	ttlDeny.ExpiresAt = now.Unix() + 300
	mustAdd(t, s, ttlDeny)

	mustAdd(t, s, baseRule(MatchDomain, "api.openai.com", "exit-default"))
	mustAdd(t, s, baseRule(MatchDomainSuffix, "jp.example.com", "tokyo-res"))
	mustAdd(t, s, baseRule(MatchDomainSuffix, "direct.example.cn", ActionDirect))

	// Store.Match must continue matching exit-deny rules inline inside sni-gate.
	for _, tc := range []struct {
		host   string
		wantID string
	}{
		{host: "dns.alidns.com", wantID: aliDeny.ID},
		{host: "doh.pub", wantID: dohDeny.ID},
		{host: "sub.doh.pub", wantID: dohDeny.ID},
	} {
		got, ok := s.Match(Request{
			SrcIP:   netip.MustParseAddr("10.0.1.11"),
			Host:    tc.host,
			DstIP:   netip.MustParseAddr("223.5.5.5"),
			DstPort: 443,
			Proto:   "tcp",
			Now:     now,
		})
		if !ok || got.Action != ActionDeny || got.ID != tc.wantID {
			t.Fatalf("Store.Match(%q) = %+v ok=%v, want deny rule %s", tc.host, got, ok, tc.wantID)
		}
	}

	var mu sync.Mutex
	pushed := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer s3cret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/providers/rules/"):
			action := strings.TrimPrefix(r.URL.Path, "/providers/rules/")
			var body struct {
				Path string `json:"path"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			raw, err := os.ReadFile(body.Path)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			count := 0
			if len(raw) > 0 {
				count = len(strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n"))
			}
			mu.Lock()
			pushed[action] = count
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/providers/rules":
			mu.Lock()
			out := struct {
				Providers map[string]map[string]any `json:"providers"`
			}{Providers: map[string]map[string]any{}}
			for a, c := range pushed {
				out.Providers[a] = map[string]any{"ruleCount": c}
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(out)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	secretPath := filepath.Join(dir, "secret")
	if err := os.WriteFile(secretPath, []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rulesDir := filepath.Join(dir, "rules")
	exp, err := NewExporter(rulesDir, srv.URL, secretPath, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	exp.KnownActions = []string{ActionDeny, "exit-default", "tokyo-res", ActionDirect}

	for _, includeExpiring := range []bool{false, true} {
		res, err := exp.Export(s.List(), now, includeExpiring)
		if err != nil {
			t.Fatalf("Export(includeExpiring=%v): %v", includeExpiring, err)
		}
		if !res.Verified {
			t.Fatalf("includeExpiring=%v: expected Verified=true: %+v", includeExpiring, res)
		}
		if res.Total != 3 {
			t.Fatalf("includeExpiring=%v: Total=%d want 3 (%+v)", includeExpiring, res.Total, res)
		}
		if res.Files[ActionDeny] != 0 || res.ProviderCounts[ActionDeny] != 0 {
			t.Fatalf("includeExpiring=%v: exit-deny must stay 0: %+v", includeExpiring, res)
		}
		if res.Files["exit-default"] != 1 || res.Files["tokyo-res"] != 1 || res.Files[ActionDirect] != 1 {
			t.Fatalf("includeExpiring=%v: unexpected exported counts: %+v", includeExpiring, res)
		}
		denyBytes, err := os.ReadFile(filepath.Join(rulesDir, "exit-deny.txt"))
		if err != nil || len(denyBytes) != 0 {
			t.Fatalf("includeExpiring=%v: exit-deny.txt = %q err=%v", includeExpiring, denyBytes, err)
		}
		for action, want := range map[string]string{
			"exit-default": "DOMAIN,api.openai.com\n",
			"tokyo-res":    "DOMAIN-SUFFIX,jp.example.com\n",
			ActionDirect:   "DOMAIN-SUFFIX,direct.example.cn\n",
		} {
			got, err := os.ReadFile(filepath.Join(rulesDir, action+".txt"))
			if err != nil {
				t.Fatalf("read %s.txt: %v", action, err)
			}
			if string(got) != want {
				t.Fatalf("%s.txt = %q want %q", action, got, want)
			}
		}
	}
}

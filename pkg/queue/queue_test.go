package queue

import (
	"bufio"
	"os"
	"path/filepath"
	"testing"
	"time"

	"sni-gate/pkg/rules"
	"sni-gate/pkg/testutil"
)

func testEvent(host, dst string, port int) Event {
	return Event{
		SrcIP:       "192.0.2.10",
		Host:        host,
		DstIP:       dst,
		DstPort:     port,
		Proto:       "tcp",
		Attribution: "tls_sni",
	}
}

func journalLines(t *testing.T, path string) int {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if len(sc.Bytes()) > 0 {
			n++
		}
	}
	return n
}

func TestEnqueueIsDurableBeforeReturn(t *testing.T) {
	path := filepath.Join(testutil.TempDir(t), "state.jsonl")
	q, err := Open(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1_700_000_000, 0)
	q.now = func() time.Time { return base }
	it, err := q.Enqueue(testEvent("example.com", "203.0.113.10", 443))
	if err != nil {
		t.Fatal(err)
	}
	if it.HitCount != 1 || it.ETLDPlusOne != "example.com" {
		t.Fatalf("item = %+v", it)
	}
	// The record must be visible to another reader without closing.
	if n := journalLines(t, path); n != 1 {
		t.Fatalf("journal lines = %d", n)
	}

	base = base.Add(time.Minute)
	it, err = q.Enqueue(testEvent("example.com", "203.0.113.10", 443))
	if err != nil {
		t.Fatal(err)
	}
	if it.HitCount != 2 || it.LastSeen != base.Unix() {
		t.Fatalf("hit aggregation = %+v", it)
	}
	if n := journalLines(t, path); n != 1 {
		t.Fatalf("repeat event should not grow journal: %d", n)
	}
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Enqueue(testEvent("x.example.com", "203.0.113.10", 443)); err == nil {
		t.Fatal("enqueue after close succeeded")
	}
}

func TestReplayRestoresPending(t *testing.T) {
	path := filepath.Join(testutil.TempDir(t), "state.jsonl")
	q, err := Open(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	// IP-only flow: host falls back to dst IP in the key.
	if _, err := q.Enqueue(Event{SrcIP: "192.0.2.1", DstIP: "198.51.100.9", DstPort: 443, Proto: "udp", Attribution: "ip_only"}); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Enqueue(Event{SrcIP: "192.0.2.1", Host: "www.example.com", DstIP: "198.51.100.9", DstPort: 443, Proto: "tcp", Attribution: "tls_sni"}); err != nil {
		t.Fatal(err)
	}
	q.Close()

	reopened, err := Open(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	items := reopened.Items()
	if len(items) != 2 {
		t.Fatalf("items = %+v", items)
	}
	var ipItem Item
	for _, it := range items {
		if it.Proto == "udp" {
			ipItem = it
		}
	}
	if ipItem.Key != "192.0.2.1|198.51.100.9|443|udp" || ipItem.ETLDPlusOne != "198.51.100.9" {
		t.Fatalf("ip item = %+v", ipItem)
	}
}

func TestCapacityIsBounded(t *testing.T) {
	path := filepath.Join(testutil.TempDir(t), "state.jsonl")
	q, err := Open(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1_700_000_000, 0)
	q.now = func() time.Time { return base }
	for _, h := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		base = base.Add(time.Second)
		if _, err := q.Enqueue(testEvent(h, "203.0.113.1", 443)); err != nil {
			t.Fatal(err)
		}
	}
	if q.Len() != 2 {
		t.Fatalf("len = %d", q.Len())
	}
	for _, it := range q.Items() {
		if it.Host == "a.example.com" {
			t.Fatal("oldest item was not evicted")
		}
	}
	// Every event stays journaled even when memory is capped.
	if n := journalLines(t, path); n != 3 {
		t.Fatalf("journal lines = %d", n)
	}
	q.Close()
}

func TestGroupsByETLD(t *testing.T) {
	q, err := Open(filepath.Join(testutil.TempDir(t), "state.jsonl"), 100)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	for _, ev := range []Event{
		testEvent("www.example.com", "203.0.113.1", 443),
		testEvent("api.example.com", "203.0.113.2", 443),
		testEvent("cdn.example.net", "203.0.113.3", 443),
	} {
		if _, err := q.Enqueue(ev); err != nil {
			t.Fatal(err)
		}
	}
	groups := q.Groups()
	if len(groups) != 2 || groups[0].ETLD != "example.com" || groups[0].Count != 2 {
		t.Fatalf("groups = %+v", groups)
	}
	if ETLDPlusOne("192.0.2.1") != "192.0.2.1" || ETLDPlusOne("") != "" {
		t.Fatal("ETLDPlusOne fallback broken")
	}
}

func TestClearMatchedAndClearAll(t *testing.T) {
	path := filepath.Join(testutil.TempDir(t), "state.jsonl")
	q, err := Open(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	events := []Event{
		testEvent("a.example.com", "203.0.113.1", 443),
		testEvent("b.example.net", "203.0.113.2", 443),
		{SrcIP: "192.0.2.9", DstIP: "203.0.113.5", DstPort: 443, Proto: "udp", Attribution: "ip_only"},
	}
	for _, ev := range events {
		if _, err := q.Enqueue(ev); err != nil {
			t.Fatal(err)
		}
	}
	rule := rules.Rule{MatchType: rules.MatchDomainSuffix, Pattern: "example.com", Action: rules.ActionDeny}
	n, err := q.ClearMatched(rule)
	if err != nil || n != 1 {
		t.Fatalf("clear matched n=%d err=%v", n, err)
	}
	if q.Len() != 2 {
		t.Fatalf("len = %d", q.Len())
	}
	// Journal must be rewritten so a restart keeps the removal.
	if n := journalLines(t, path); n != 2 {
		t.Fatalf("journal lines after rewrite = %d", n)
	}
	ipRule := rules.Rule{MatchType: rules.MatchIPCIDR, Pattern: "203.0.113.5/32", Action: rules.ActionDeny}
	if n, err := q.ClearMatched(ipRule); err != nil || n != 1 {
		t.Fatalf("clear ip n=%d err=%v", n, err)
	}
	if err := q.ClearAll(); err != nil {
		t.Fatal(err)
	}
	if q.Len() != 0 || journalLines(t, path) != 0 {
		t.Fatalf("clear all left items: len=%d", q.Len())
	}
}

// Package queue implements the synchronous, journaled approval queue.
package queue

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"sni-gate/pkg/atomicfile"
	"sni-gate/pkg/rules"
)

// Event is one sniffed flow awaiting a decision.
type Event struct {
	SrcIP       string
	Host        string
	DstIP       string
	DstPort     int
	Proto       string
	Attribution string
}

// Item is a deduplicated pending flow.
type Item struct {
	Key         string `json:"key"`
	SrcIP       string `json:"src_ip"`
	Host        string `json:"host"`
	DstIP       string `json:"dst_ip"`
	DstPort     int    `json:"dst_port"`
	Proto       string `json:"proto"`
	HitCount    int    `json:"hit_count"`
	FirstSeen   int64  `json:"first_seen"`
	LastSeen    int64  `json:"last_seen"`
	Attribution string `json:"attribution"`
	ETLDPlusOne string `json:"etld_plus_one"`
}

// Group aggregates items by registrable domain.
type Group struct {
	ETLD  string `json:"etld"`
	Count int    `json:"count"`
	Hits  int    `json:"hits"`
	Items []Item `json:"items"`
}

// Queue keeps the pending set in memory and journals every first-seen event
// before Enqueue returns.
type Queue struct {
	mu    sync.Mutex
	path  string
	max   int
	now   func() time.Time
	items map[string]*Item
	file  *os.File
	w     *bufio.Writer
}

// Open replays the journal at path and opens it for appends.
func Open(path string, max int) (*Queue, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("journal path must not be empty")
	}
	if max <= 0 {
		max = 200000
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create journal dir: %w", err)
	}
	q := &Queue{path: path, max: max, now: time.Now, items: map[string]*Item{}}
	if err := q.replay(); err != nil {
		return nil, err
	}
	if err := q.openLocked(); err != nil {
		return nil, err
	}
	return q, nil
}

func (q *Queue) replay() error {
	f, err := os.Open(q.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("open journal: %w", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var it Item
		if err := json.Unmarshal(line, &it); err != nil {
			continue // torn tail or manual edit; never fail startup
		}
		if it.Key == "" {
			it.Key = keyFor(it.SrcIP, hostOrDst(it.Host, it.DstIP), it.DstPort, it.Proto)
		}
		if it.ETLDPlusOne == "" {
			it.ETLDPlusOne = ETLDPlusOne(hostOrDst(it.Host, it.DstIP))
		}
		if cur, ok := q.items[it.Key]; ok {
			if it.HitCount > cur.HitCount {
				cur.HitCount = it.HitCount
			}
			if it.FirstSeen < cur.FirstSeen {
				cur.FirstSeen = it.FirstSeen
			}
			if it.LastSeen > cur.LastSeen {
				cur.LastSeen = it.LastSeen
			}
			continue
		}
		if len(q.items) >= q.max {
			q.evictOldestLocked()
		}
		cp := it
		q.items[cp.Key] = &cp
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("read journal: %w", err)
	}
	return nil
}

func (q *Queue) openLocked() error {
	f, err := os.OpenFile(q.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open journal for append: %w", err)
	}
	q.file = f
	q.w = bufio.NewWriterSize(f, 32*1024)
	return nil
}

// Enqueue records an event and returns its pending item. The first-seen event
// is durable (flushed and fsynced) before Enqueue returns success.
func (q *Queue) Enqueue(ev Event) (Item, error) {
	name := hostOrDst(ev.Host, ev.DstIP)
	key := keyFor(ev.SrcIP, name, ev.DstPort, ev.Proto)
	now := q.now().Unix()

	q.mu.Lock()
	defer q.mu.Unlock()
	if it, ok := q.items[key]; ok {
		it.HitCount++
		it.LastSeen = now
		if ev.Attribution != "" {
			it.Attribution = ev.Attribution
		}
		return *it, nil
	}
	it := &Item{
		Key:         key,
		SrcIP:       ev.SrcIP,
		Host:        ev.Host,
		DstIP:       ev.DstIP,
		DstPort:     ev.DstPort,
		Proto:       ev.Proto,
		HitCount:    1,
		FirstSeen:   now,
		LastSeen:    now,
		Attribution: ev.Attribution,
		ETLDPlusOne: ETLDPlusOne(name),
	}
	line, err := json.Marshal(it)
	if err != nil {
		return Item{}, fmt.Errorf("encode event: %w", err)
	}
	if q.w == nil {
		return Item{}, errors.New("queue is closed")
	}
	if _, err := q.w.Write(append(line, '\n')); err != nil {
		return Item{}, fmt.Errorf("journal write: %w", err)
	}
	if err := q.w.Flush(); err != nil {
		return Item{}, fmt.Errorf("journal flush: %w", err)
	}
	if err := q.file.Sync(); err != nil {
		return Item{}, fmt.Errorf("journal sync: %w", err)
	}
	if len(q.items) >= q.max {
		q.evictOldestLocked()
	}
	q.items[key] = it
	return *it, nil
}

func (q *Queue) evictOldestLocked() {
	var oldestKey string
	var oldest int64
	for k, it := range q.items {
		if oldestKey == "" || it.LastSeen < oldest {
			oldestKey, oldest = k, it.LastSeen
		}
	}
	if oldestKey != "" {
		delete(q.items, oldestKey)
	}
}

// Items returns a snapshot sorted by LastSeen descending.
func (q *Queue) Items() []Item {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]Item, 0, len(q.items))
	for _, it := range q.items {
		out = append(out, *it)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastSeen != out[j].LastSeen {
			return out[i].LastSeen > out[j].LastSeen
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// Groups aggregates the pending items by eTLD+1.
func (q *Queue) Groups() []Group {
	items := q.Items()
	by := map[string]*Group{}
	for _, it := range items {
		etld := it.ETLDPlusOne
		if etld == "" {
			etld = it.Host
		}
		g, ok := by[etld]
		if !ok {
			g = &Group{ETLD: etld}
			by[etld] = g
		}
		g.Items = append(g.Items, it)
		g.Count++
		g.Hits += it.HitCount
	}
	out := make([]Group, 0, len(by))
	for _, g := range by {
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Hits != out[j].Hits {
			return out[i].Hits > out[j].Hits
		}
		return out[i].ETLD < out[j].ETLD
	})
	return out
}

// Len returns the number of pending items.
func (q *Queue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items)
}

// ClearMatched removes pending items covered by rule and rewrites the journal.
func (q *Queue) ClearMatched(rule rules.Rule) (int, error) {
	return q.clear(func(it Item) bool {
		return rule.Matches(rules.Request{
			SrcIP:   parseAddr(it.SrcIP),
			Host:    it.Host,
			DstIP:   parseAddr(it.DstIP),
			DstPort: it.DstPort,
			Proto:   it.Proto,
			Now:     q.now(),
		})
	})
}

// ClearAll drops every pending item.
func (q *Queue) ClearAll() error {
	_, err := q.clear(func(Item) bool { return true })
	return err
}

func (q *Queue) clear(match func(Item) bool) (int, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	removed := 0
	remaining := make([]Item, 0, len(q.items))
	for k, it := range q.items {
		if match(*it) {
			delete(q.items, k)
			removed++
			continue
		}
		remaining = append(remaining, *it)
	}
	if removed == 0 {
		return 0, nil
	}
	if err := q.rewriteLocked(remaining); err != nil {
		return removed, err
	}
	return removed, nil
}

func (q *Queue) rewriteLocked(items []Item) error {
	if q.w != nil {
		if err := q.w.Flush(); err != nil {
			return fmt.Errorf("flush journal: %w", err)
		}
	}
	if q.file != nil {
		_ = q.file.Close()
		q.file, q.w = nil, nil
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Key < items[j].Key })
	var buf strings.Builder
	for _, it := range items {
		line, err := json.Marshal(it)
		if err != nil {
			return fmt.Errorf("encode item: %w", err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	if err := atomicfile.Write(q.path, []byte(buf.String())); err != nil {
		_ = q.openLocked() // best effort: keep accepting events
		return fmt.Errorf("rewrite journal: %w", err)
	}
	return q.openLocked()
}

// Close flushes and closes the journal.
func (q *Queue) Close() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.w != nil {
		err := q.w.Flush()
		q.w = nil
		if q.file != nil {
			q.file.Close()
			q.file = nil
		}
		return err
	}
	return nil
}

// Path returns the journal path.
func (q *Queue) Path() string { return q.path }

func keyFor(src, name string, port int, proto string) string {
	return fmt.Sprintf("%s|%s|%d|%s", src, name, port, proto)
}

func hostOrDst(host, dst string) string {
	if host != "" {
		return host
	}
	return dst
}

// ETLDPlusOne returns the registrable domain, or the input when it is an IP
// literal or cannot be reduced.
func ETLDPlusOne(host string) string {
	if host == "" {
		return ""
	}
	etld, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return host
	}
	return etld
}

func parseAddr(s string) netip.Addr {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}
	}
	return a
}

// ClearKey removes a single pending key and returns whether it existed.
func (q *Queue) ClearKey(key string) (bool, error) {
	n, err := q.clear(func(it Item) bool { return it.Key == key })
	return n > 0, err
}

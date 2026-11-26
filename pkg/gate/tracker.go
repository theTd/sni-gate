package gate

import (
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
)

// ConnInfo is a snapshot of an approved, active flow.
type ConnInfo struct {
	ID      string `json:"id"`
	Proto   string `json:"proto"`
	SrcIP   string `json:"src_ip"`
	Host    string `json:"host"`
	DstIP   string `json:"dst_ip"`
	DstPort int    `json:"dst_port"`
	Action  string `json:"action"`
	RuleID  string `json:"rule_id"`
	Since   int64  `json:"since"`
}

type trackedConn struct {
	info    ConnInfo
	closeFn func()
}

// Tracker owns all approved connections so a revoked rule can drop them
// immediately.
type Tracker struct {
	mu    sync.Mutex
	conns map[string]*trackedConn
	seq   atomic.Uint64
}

// NewTracker returns an empty tracker.
func NewTracker() *Tracker {
	return &Tracker{conns: map[string]*trackedConn{}}
}

// Register tracks a connection. The returned id must be passed to Unregister
// when the flow ends.
func (t *Tracker) Register(info ConnInfo, closeFn func()) string {
	id := "c" + strconv.FormatUint(t.seq.Add(1), 10)
	info.ID = id
	t.mu.Lock()
	t.conns[id] = &trackedConn{info: info, closeFn: closeFn}
	t.mu.Unlock()
	return id
}

// Unregister forgets a connection idempotently.
func (t *Tracker) Unregister(id string) {
	t.mu.Lock()
	delete(t.conns, id)
	t.mu.Unlock()
}

// Close closes one connection.
func (t *Tracker) Close(id string) bool {
	t.mu.Lock()
	c, ok := t.conns[id]
	if ok {
		delete(t.conns, id)
	}
	t.mu.Unlock()
	if ok {
		callClose(c.closeFn)
	}
	return ok
}

// CloseByRule closes every connection approved by ruleID and returns how many
// were closed.
func (t *Tracker) CloseByRule(ruleID string) int {
	return t.closeWhere(func(c *trackedConn) bool { return c.info.RuleID == ruleID })
}

// CloseAll closes every tracked connection.
func (t *Tracker) CloseAll() int {
	return t.closeWhere(func(*trackedConn) bool { return true })
}

func (t *Tracker) closeWhere(match func(*trackedConn) bool) int {
	t.mu.Lock()
	var closing []*trackedConn
	for id, c := range t.conns {
		if match(c) {
			closing = append(closing, c)
			delete(t.conns, id)
		}
	}
	t.mu.Unlock()
	for _, c := range closing {
		callClose(c.closeFn)
	}
	return len(closing)
}

func callClose(fn func()) {
	if fn != nil {
		fn()
	}
}

// List returns snapshots sorted by start time.
func (t *Tracker) List() []ConnInfo {
	t.mu.Lock()
	out := make([]ConnInfo, 0, len(t.conns))
	for _, c := range t.conns {
		out = append(out, c.info)
	}
	t.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Since != out[j].Since {
			return out[i].Since < out[j].Since
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Count returns the number of active flows.
func (t *Tracker) Count() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.conns)
}

package rules

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"sni-gate/pkg/atomicfile"
)

type stateDoc struct {
	Version int    `json:"version"`
	Rules   []Rule `json:"rules"`
}

// Store is the single source of truth for rules. All mutations are persisted
// atomically before they are acknowledged.
type Store struct {
	mu       sync.RWMutex
	path     string
	rules    map[string]Rule
	onRevoke func(Rule)
	now      func() time.Time

	reaperStop chan struct{}
	reaperWG   sync.WaitGroup
}

// NewStore returns a store backed by path. Call Load before serving.
func NewStore(path string) *Store {
	return &Store{path: path, rules: map[string]Rule{}, now: time.Now}
}

// SetOnRevoke registers the callback fired when a rule is removed or expires.
func (s *Store) SetOnRevoke(fn func(Rule)) {
	s.mu.Lock()
	s.onRevoke = fn
	s.mu.Unlock()
}

// Path returns the persistence path.
func (s *Store) Path() string { return s.path }

// Load replaces in-memory state with the persisted document. A missing file is
// treated as an empty store.
func (s *Store) Load() error {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read state: %w", err)
	}
	var doc stateDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("parse state: %w", err)
	}
	loaded := make(map[string]Rule, len(doc.Rules))
	now := s.now()
	for _, r := range doc.Rules {
		if r.Expired(now) {
			continue
		}
		if err := r.Normalize(now); err != nil {
			continue
		}
		loaded[r.ID] = r
	}
	s.mu.Lock()
	s.rules = loaded
	s.mu.Unlock()
	return nil
}

// Add normalizes, persists and installs a rule.
func (s *Store) Add(r Rule) (Rule, error) {
	if err := r.Normalize(s.now()); err != nil {
		return Rule{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.rules[r.ID]; exists {
		return Rule{}, fmt.Errorf("rule %s already exists", r.ID)
	}
	s.rules[r.ID] = r
	if err := s.persistLocked(); err != nil {
		delete(s.rules, r.ID)
		return Rule{}, err
	}
	return r, nil
}

// Remove deletes a rule, persists the change and fires onRevoke.
func (s *Store) Remove(id string) (Rule, bool, error) {
	s.mu.Lock()
	r, ok := s.rules[id]
	if !ok {
		s.mu.Unlock()
		return Rule{}, false, nil
	}
	delete(s.rules, id)
	if err := s.persistLocked(); err != nil {
		s.rules[id] = r
		s.mu.Unlock()
		return Rule{}, false, err
	}
	fn := s.onRevoke
	s.mu.Unlock()
	if fn != nil {
		fn(r)
	}
	return r, true, nil
}

// ClearExcept removes every rule that keep does not claim, persists the reduced
// state and fires onRevoke for each removed rule (in ID order) so tracked
// connections bound to them are closed immediately. Rules kept by the predicate
// are never revoked: their connections stay open. A nil keep clears everything.
// It is a no-op (and writes nothing) when no rule would be removed.
func (s *Store) ClearExcept(keep func(Rule) bool) ([]Rule, error) {
	s.mu.Lock()
	prev := s.rules
	kept := make(map[string]Rule, len(prev))
	var removed []Rule
	for id, r := range prev {
		if keep != nil && keep(r) {
			kept[id] = r
			continue
		}
		removed = append(removed, r)
	}
	if len(removed) == 0 {
		s.mu.Unlock()
		return nil, nil
	}
	// Deterministic callback order: every exit-deny rule must not race other
	// revocations against the gate's tracker.
	sort.Slice(removed, func(i, j int) bool { return removed[i].ID < removed[j].ID })
	s.rules = kept
	if err := s.persistLocked(); err != nil {
		// Keep the rules in memory: revocation must never silently diverge
		// from disk.
		s.rules = prev
		s.mu.Unlock()
		return nil, err
	}
	fn := s.onRevoke
	s.mu.Unlock()
	if fn != nil {
		for _, r := range removed {
			fn(r)
		}
	}
	return removed, nil
}

// Clear removes every rule, persists the empty state and fires onRevoke for
// each removed rule (in ID order) so tracked connections bound to them are
// closed immediately. It is a no-op on an already empty store.
func (s *Store) Clear() ([]Rule, error) {
	return s.ClearExcept(nil)
}

// Get returns a copy of a rule.
func (s *Store) Get(id string) (Rule, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.rules[id]
	return r, ok
}

// List returns rules newest first.
func (s *Store) List() []Rule {
	s.mu.RLock()
	out := make([]Rule, 0, len(s.rules))
	for _, r := range s.rules {
		out = append(out, r)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt > out[j].CreatedAt
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Count returns the number of live rules.
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.rules)
}

// Match returns the highest-priority live rule for req.
func (s *Store) Match(req Request) (Rule, bool) {
	now := s.now()
	req.Now = now
	s.mu.RLock()
	var best Rule
	found := false
	for _, r := range s.rules {
		if !r.Matches(req) {
			continue
		}
		if !found || r.compare(best) > 0 {
			best, found = r, true
		}
	}
	s.mu.RUnlock()
	return best, found
}

// Reap removes expired rules and returns them. Callbacks run after the state is
// persisted.
func (s *Store) Reap(now time.Time) []Rule {
	s.mu.Lock()
	var expired []Rule
	for id, r := range s.rules {
		if r.Expired(now) {
			expired = append(expired, r)
			delete(s.rules, id)
		}
	}
	var err error
	if len(expired) > 0 {
		err = s.persistLocked()
		if err != nil {
			// Keep the rules in memory: revocation must not silently diverge
			// from disk. The next tick retries.
			for _, r := range expired {
				s.rules[r.ID] = r
			}
			expired = nil
		}
	}
	fn := s.onRevoke
	s.mu.Unlock()
	if err == nil && fn != nil {
		for _, r := range expired {
			fn(r)
		}
	}
	return expired
}

// StartReaper launches the TTL reaper. A non-positive interval disables it.
func (s *Store) StartReaper(interval time.Duration) {
	if interval <= 0 {
		return
	}
	s.mu.Lock()
	if s.reaperStop != nil {
		s.mu.Unlock()
		return
	}
	stop := make(chan struct{})
	s.reaperStop = stop
	s.reaperWG.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.reaperWG.Done()
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case now := <-t.C:
				s.Reap(now)
			}
		}
	}()
}

// StopReaper stops the TTL reaper and waits for it to exit.
func (s *Store) StopReaper() {
	s.mu.Lock()
	stop := s.reaperStop
	s.reaperStop = nil
	s.mu.Unlock()
	if stop != nil {
		close(stop)
		s.reaperWG.Wait()
	}
}

func (s *Store) persistLocked() error {
	doc := stateDoc{Version: 1, Rules: make([]Rule, 0, len(s.rules))}
	for _, r := range s.rules {
		doc.Rules = append(doc.Rules, r)
	}
	sort.Slice(doc.Rules, func(i, j int) bool { return doc.Rules[i].ID < doc.Rules[j].ID })
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	if err := atomicfile.Write(s.path, raw); err != nil {
		return fmt.Errorf("persist state: %w", err)
	}
	return nil
}

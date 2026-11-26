package ui

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"sni-gate/pkg/config"
	"sni-gate/pkg/gate"
	"sni-gate/pkg/queue"
	"sni-gate/pkg/rules"
	"sni-gate/pkg/sandbox"
	"sni-gate/pkg/testutil"
)

type harness struct {
	srv    *httptest.Server
	store  *rules.Store
	queue  *queue.Queue
	gate   *gate.Gate
	api    *Server
	rtPath string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessExporter(t, "", "")
}

// newHarnessExporter builds the same harness with an exporter pointed at api.
func newHarnessExporter(t *testing.T, api, secretFile string) *harness {
	t.Helper()
	dir := testutil.TempDir(t)
	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.StatePath = filepath.Join(dir, "state.json")
	cfg.JournalPath = filepath.Join(dir, "state.jsonl")
	cfg.RulesDir = filepath.Join(dir, "rules")
	cfg.Gate.Exits = map[string]string{"exit-default": "127.0.0.1:7900"}
	cfg.Mihomo.API = api

	store := rules.NewStore(cfg.StatePath)
	q, err := queue.Open(cfg.JournalPath, 100)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { q.Close() })
	g := gate.New(gate.Options{
		PeekTimeout: 100 * time.Millisecond,
		TCPPeekMax:  4096,
		Exits:       cfg.Gate.Exits,
		DialTimeout: time.Second,
	}, store, q, slog.New(slog.NewTextHandler(io.Discard, nil)))
	store.SetOnRevoke(func(r rules.Rule) { g.Tracker().CloseByRule(r.ID) })
	exp, err := rules.NewExporter(cfg.RulesDir, api, secretFile, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	exp.KnownActions = cfg.KnownExits()
	s := New(cfg, store, q, g, exp, slog.New(slog.NewTextHandler(io.Discard, nil)))
	rtPath := config.RuntimePath(cfg.StatePath)
	s.SetRuntimePath(rtPath)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return &harness{srv: ts, store: store, queue: q, gate: g, api: s, rtPath: rtPath}
}

func (h *harness) get(t *testing.T, path string) (int, []byte) {
	t.Helper()
	res, err := http.Get(h.srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, body
}

func (h *harness) do(t *testing.T, method, path, body string) (int, []byte) {
	t.Helper()
	return h.doWith(t, method, path, body, nil)
}

// doWith is do plus request headers (X-Forwarded-For in the sandbox tests).
func (h *harness) doWith(t *testing.T, method, path, body string, header map[string]string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, h.srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, out
}

func TestStatusAndStatic(t *testing.T) {
	h := newHarness(t)
	code, body := h.get(t, "/api/status")
	if code != 200 {
		t.Fatalf("status code %d", code)
	}
	var st statusResp
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatal(err)
	}
	if st.Pending != 0 || st.Rules != 0 || st.ForceQUICReject {
		t.Fatalf("status = %+v", st)
	}
	if !contains(st.Exits, "exit-default") || !contains(st.Exits, "exit-deny") {
		t.Fatalf("exits = %v", st.Exits)
	}

	res, err := http.Get(h.srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	page, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || !strings.Contains(string(page), "待审批队列") {
		t.Fatalf("index not served: %d", res.StatusCode)
	}
	for _, marker := range []string{
		`id="default-match-type"`, `id="default-ttl"`, `id="auto-refresh"`, `id="queue-list"`,
		`id="work-mode-bar"`, `id="mode-banner"`, `id="unmatched-action"`, `id="stun-action"`,
	} {
		if !strings.Contains(string(page), marker) {
			t.Fatalf("index missing %s", marker)
		}
	}
	csp := res.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'self'") || strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("CSP = %q", csp)
	}
	for _, p := range []string{"/app.js", "/style.css"} {
		r, err := http.Get(h.srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, r.Body)
		r.Body.Close()
		if r.StatusCode != 200 {
			t.Fatalf("%s status = %d", p, r.StatusCode)
		}
	}
}

func TestStatusDefaultDirectCount(t *testing.T) {
	h := newHarness(t)
	code, body := h.get(t, "/api/status")
	if code != 200 || !strings.Contains(string(body), `"default_direct_count":0`) {
		t.Fatalf("status without list: %d %s", code, body)
	}
	dir := testutil.TempDir(t)
	listPath := filepath.Join(dir, "china.conf")
	if err := os.WriteFile(listPath, []byte("server=/a.cn/127.0.0.1#6053\nserver=/b.cn/127.0.0.1#6053\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := rules.LoadDefaultDirectFiles([]string{listPath})
	if err != nil {
		t.Fatal(err)
	}
	h.gate.SetDefaultDirect(list)
	code, body = h.get(t, "/api/status")
	if code != 200 || !strings.Contains(string(body), `"default_direct_count":2`) {
		t.Fatalf("status with list: %d %s", code, body)
	}
	// The list is never persisted as rules nor exported to Mihomo.
	if h.store.Count() != 0 {
		t.Fatalf("store gained %d rules", h.store.Count())
	}
	code, body = h.do(t, http.MethodPost, "/api/sync", "")
	if code != 200 {
		t.Fatalf("sync: %d %s", code, body)
	}
	var res rules.SyncResult
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatal(err)
	}
	if res.Total != 0 {
		t.Fatalf("export wrote %d lines", res.Total)
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(h.queue.Path()), "rules", "exit-direct.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 0 {
		t.Fatalf("exit-direct.txt = %q", raw)
	}
}

// fakeMihomo is a minimal external-controller: it records provider PUTs and
// answers /providers/rules with the real line counts of the files it was told
// about, so Exporter.Export's verification succeeds.
type fakeMihomo struct {
	mu    sync.Mutex
	files map[string]string // provider -> absolute path
	puts  int
}

func (f *fakeMihomo) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer test-secret" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	const prefix = "/providers/rules/"
	switch {
	case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, prefix):
		name := strings.TrimPrefix(r.URL.Path, prefix)
		var body struct {
			Path string `json:"path"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.files[name] = body.Path
		f.puts++
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && r.URL.Path == "/providers/rules":
		// Real Mihomo wraps the map in {"providers": {...}}.
		f.mu.Lock()
		out := struct {
			Providers map[string]map[string]any `json:"providers"`
		}{Providers: make(map[string]map[string]any, len(f.files))}
		for name, path := range f.files {
			out.Providers[name] = map[string]any{
				"name":      name,
				"type":      "inline",
				"behavior":  "domain",
				"ruleCount": countLines(path),
			}
		}
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeMihomo) putCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.puts
}

func (f *fakeMihomo) providerPath(name string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path, ok := f.files[name]
	return path, ok
}

func countLines(path string) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		return -1 // never matches, so the test fails loudly
	}
	n := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if line != "" {
			n++
		}
	}
	return n
}

func TestRuleMutationsAutoSyncToMihomo(t *testing.T) {
	mock := &fakeMihomo{files: map[string]string{}}
	ts := httptest.NewServer(mock)
	secretFile := filepath.Join(testutil.TempDir(t), "mihomo.secret")
	if err := os.WriteFile(secretFile, []byte("test-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newHarnessExporter(t, ts.URL, secretFile)
	rulesDir := filepath.Join(filepath.Dir(h.queue.Path()), "rules")
	providerFile := filepath.Join(rulesDir, "exit-default.txt")

	// Adding a rule must write the provider file and PUT it before 201 returns.
	code, body := h.do(t, http.MethodPost, "/api/rules", `{"match_type":"domain_suffix","pattern":"sync.example.com","action":"exit-default"}`)
	if code != http.StatusCreated {
		t.Fatalf("add rule: %d %s", code, body)
	}
	raw, err := os.ReadFile(providerFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "DOMAIN-SUFFIX,sync.example.com\n" {
		t.Fatalf("provider file = %q", raw)
	}
	if mock.putCount() == 0 {
		t.Fatal("no provider PUT after rule add")
	}
	if name, ok := mock.providerPath("exit-default"); !ok || name != providerFile {
		t.Fatalf("provider path = %q ok=%v", name, ok)
	}

	// Deleting it must empty the file and PUT again.
	var added rules.Rule
	if err := json.Unmarshal(body, &added); err != nil {
		t.Fatal(err)
	}
	before := mock.putCount()
	code, body = h.do(t, http.MethodDelete, "/api/rules/"+added.ID, "")
	if code != 200 {
		t.Fatalf("delete rule: %d %s", code, body)
	}
	raw, err = os.ReadFile(providerFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 0 {
		t.Fatalf("provider file after delete = %q", raw)
	}
	if mock.putCount() <= before {
		t.Fatal("no provider PUT after rule delete")
	}

	// Adding an exit-deny rule must persist in sni-gate's store while keeping
	// Mihomo's global exit-deny.txt provider empty.
	denyFile := filepath.Join(rulesDir, "exit-deny.txt")
	code, body = h.do(t, http.MethodPost, "/api/rules", `{"match_type":"domain","pattern":"dns.alidns.com","action":"exit-deny"}`)
	if code != http.StatusCreated {
		t.Fatalf("add deny rule: %d %s", code, body)
	}
	var addedDeny rules.Rule
	if err := json.Unmarshal(body, &addedDeny); err != nil {
		t.Fatal(err)
	}
	denyRaw, err := os.ReadFile(denyFile)
	if err != nil || len(denyRaw) != 0 {
		t.Fatalf("exit-deny.txt after add = %q err=%v", denyRaw, err)
	}
	if name, ok := mock.providerPath("exit-deny"); !ok || name != denyFile {
		t.Fatalf("exit-deny provider path = %q ok=%v", name, ok)
	}
	if code, body = h.do(t, http.MethodDelete, "/api/rules/"+addedDeny.ID, ""); code != 200 {
		t.Fatalf("delete deny rule: %d %s", code, body)
	}

	// A failing Mihomo must never fail the mutation itself.
	ts.Close()
	code, body = h.do(t, http.MethodPost, "/api/rules", `{"match_type":"domain","pattern":"offline.example.com","action":"exit-default"}`)
	if code != http.StatusCreated {
		t.Fatalf("add rule with dead mihomo: %d %s", code, body)
	}
	if h.store.Count() != 1 {
		t.Fatalf("rule not persisted: %d", h.store.Count())
	}
	if raw := countLines(providerFile); raw != 1 {
		t.Fatalf("local provider file not written without mihomo: %d", raw)
	}
}

func TestRulesClearRemovesEverythingAndSyncs(t *testing.T) {
	mock := &fakeMihomo{files: map[string]string{}}
	ts := httptest.NewServer(mock)
	defer ts.Close()
	secretFile := filepath.Join(testutil.TempDir(t), "mihomo.secret")
	if err := os.WriteFile(secretFile, []byte("test-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newHarnessExporter(t, ts.URL, secretFile)
	rulesDir := filepath.Join(filepath.Dir(h.queue.Path()), "rules")
	providerFile := filepath.Join(rulesDir, "exit-default.txt")
	denyFile := filepath.Join(rulesDir, "exit-deny.txt")

	// Neither rule is DoH protection, so "clear all" removes both.
	for _, payload := range []string{
		`{"match_type":"domain","pattern":"ads.example.com","action":"exit-deny"}`,
		`{"match_type":"domain_suffix","pattern":"keep.example.com","action":"exit-default"}`,
	} {
		code, body := h.do(t, http.MethodPost, "/api/rules", payload)
		if code != http.StatusCreated {
			t.Fatalf("add rule %s: %d %s", payload, code, body)
		}
	}
	if h.store.Count() != 2 {
		t.Fatalf("rules before clear = %d", h.store.Count())
	}
	if n := countLines(providerFile); n != 1 {
		t.Fatalf("exit-default.txt before clear = %d lines", n)
	}
	if n := countLines(denyFile); n != 0 {
		t.Fatalf("exit-deny.txt before clear = %d lines", n)
	}

	// A tracked connection bound to one of the rules must be closed by the clear.
	var boundID string
	for _, r := range h.store.List() {
		if r.Action == "exit-default" {
			boundID = r.ID
		}
	}
	var closed int
	h.gate.Tracker().Register(gate.ConnInfo{RuleID: boundID, Proto: "tcp", SrcIP: "192.0.2.30"}, func() { closed++ })
	if h.gate.Tracker().Count() != 1 {
		t.Fatalf("tracked = %d", h.gate.Tracker().Count())
	}

	before := mock.putCount()
	code, body := h.do(t, http.MethodPost, "/api/rules/clear", `{}`)
	if code != http.StatusOK {
		t.Fatalf("clear rules: %d %s", code, body)
	}
	var res struct {
		Cleared   int `json:"cleared"`
		Remaining int `json:"remaining"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatal(err)
	}
	if res.Cleared != 2 || res.Remaining != 0 {
		t.Fatalf("clear response = %s", body)
	}
	if h.store.Count() != 0 {
		t.Fatalf("store still holds %d rules", h.store.Count())
	}
	if closed != 1 || h.gate.Tracker().Count() != 0 {
		t.Fatalf("clear did not revoke the bound connection: closed=%d tracked=%d", closed, h.gate.Tracker().Count())
	}

	// Both provider files are emptied locally and pushed to Mihomo.
	if mock.putCount() <= before {
		t.Fatal("no provider PUT after clearing rules")
	}
	for _, path := range []string{providerFile, denyFile} {
		raw, err := os.ReadFile(path)
		if err != nil || len(raw) != 0 {
			t.Fatalf("%s after clear = %q err=%v", path, raw, err)
		}
	}
	if name, ok := mock.providerPath("exit-default"); !ok || name != providerFile {
		t.Fatalf("exit-default provider path = %q ok=%v", name, ok)
	}

	code, body = h.get(t, "/api/rules")
	if code != http.StatusOK || !strings.Contains(string(body), `"rules":[]`) {
		t.Fatalf("rules after clear: %d %s", code, body)
	}
}

func TestRulesClearKeepsDoHProtection(t *testing.T) {
	mock := &fakeMihomo{files: map[string]string{}}
	ts := httptest.NewServer(mock)
	defer ts.Close()
	secretFile := filepath.Join(testutil.TempDir(t), "mihomo.secret")
	if err := os.WriteFile(secretFile, []byte("test-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newHarnessExporter(t, ts.URL, secretFile)
	rulesDir := filepath.Join(filepath.Dir(h.queue.Path()), "rules")
	providerFile := filepath.Join(rulesDir, "exit-default.txt")
	denyFile := filepath.Join(rulesDir, "exit-deny.txt")

	const dohNote = "防 DoH 绕过路由器 DNS"
	payloads := []string{
		`{"match_type":"domain","pattern":"dns.alidns.com","action":"exit-deny","note":"` + dohNote + `"}`,
		`{"match_type":"domain","pattern":"doh.pub","action":"exit-deny","note":"` + dohNote + `"}`,
		`{"match_type":"domain","pattern":"dns.google","action":"exit-deny","note":"` + dohNote + `"}`,
		`{"match_type":"domain","pattern":"ads.example.com","action":"exit-deny"}`,
		`{"match_type":"domain_suffix","pattern":"keep.example.com","action":"exit-default"}`,
	}
	addedIDs := make([]string, 0, len(payloads))
	for _, payload := range payloads {
		code, body := h.do(t, http.MethodPost, "/api/rules", payload)
		if code != http.StatusCreated {
			t.Fatalf("add rule %s: %d %s", payload, code, body)
		}
		var added rules.Rule
		if err := json.Unmarshal(body, &added); err != nil {
			t.Fatal(err)
		}
		addedIDs = append(addedIDs, added.ID)
	}
	const protectedCount = 3
	if h.store.Count() != len(payloads) {
		t.Fatalf("rules before clear = %d", h.store.Count())
	}

	// GET /api/rules must expose exactly the DoH-protection ids.
	code, body := h.get(t, "/api/rules")
	if code != http.StatusOK {
		t.Fatalf("list rules: %d %s", code, body)
	}
	var listResp struct {
		Rules        []rules.Rule `json:"rules"`
		ProtectedIDs []string     `json:"protected_ids"`
	}
	if err := json.Unmarshal(body, &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.ProtectedIDs) != protectedCount {
		t.Fatalf("protected_ids = %v want %d entries", listResp.ProtectedIDs, protectedCount)
	}
	for _, id := range addedIDs[:protectedCount] {
		if !slices.Contains(listResp.ProtectedIDs, id) {
			t.Fatalf("protected_ids = %v missing DoH rule %s", listResp.ProtectedIDs, id)
		}
	}
	// A non-DoH deny rule is never protected.
	if slices.Contains(listResp.ProtectedIDs, addedIDs[3]) {
		t.Fatalf("non-DoH deny rule was protected: %v", listResp.ProtectedIDs)
	}

	// One connection bound to a kept rule, one bound to a rule about to be
	// cleared: only the latter may be closed.
	var keptClosed, clearedClosed int
	h.gate.Tracker().Register(gate.ConnInfo{RuleID: addedIDs[0], Proto: "tcp", SrcIP: "192.0.2.40"}, func() { keptClosed++ })
	h.gate.Tracker().Register(gate.ConnInfo{RuleID: addedIDs[4], Proto: "tcp", SrcIP: "192.0.2.41"}, func() { clearedClosed++ })
	if h.gate.Tracker().Count() != 2 {
		t.Fatalf("tracked = %d", h.gate.Tracker().Count())
	}

	before := mock.putCount()
	code, body = h.do(t, http.MethodPost, "/api/rules/clear", `{}`)
	if code != http.StatusOK {
		t.Fatalf("clear rules: %d %s", code, body)
	}
	var res struct {
		Cleared   int `json:"cleared"`
		Kept      int `json:"kept"`
		Remaining int `json:"remaining"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatal(err)
	}
	if res.Cleared != 2 || res.Kept != protectedCount || res.Remaining != protectedCount {
		t.Fatalf("clear response = %s", body)
	}
	if h.store.Count() != protectedCount {
		t.Fatalf("store holds %d rules after clear", h.store.Count())
	}
	for _, r := range h.store.List() {
		if !rules.IsDoHProtection(r) {
			t.Fatalf("non-protected rule survived: %+v", r)
		}
	}
	if clearedClosed != 1 {
		t.Fatalf("cleared rule's connection not closed: %d", clearedClosed)
	}
	if keptClosed != 0 {
		t.Fatalf("kept DoH rule's connection was closed: %d", keptClosed)
	}
	if h.gate.Tracker().Count() != 1 {
		t.Fatalf("tracked after clear = %d", h.gate.Tracker().Count())
	}

	// Clearing is a mutation: the reduced providers are pushed and the normal
	// exit file is empty while exit-deny stays out of Mihomo entirely.
	if mock.putCount() <= before {
		t.Fatal("no provider PUT after clearing rules")
	}
	for _, path := range []string{providerFile, denyFile} {
		raw, err := os.ReadFile(path)
		if err != nil || len(raw) != 0 {
			t.Fatalf("%s after clear = %q err=%v", path, raw, err)
		}
	}
	if name, ok := mock.providerPath("exit-default"); !ok || name != providerFile {
		t.Fatalf("exit-default provider path = %q ok=%v", name, ok)
	}

	// Only DoH rules remain: clearing again reports nothing cleared and changes
	// nothing.
	code, body = h.do(t, http.MethodPost, "/api/rules/clear", `{}`)
	if code != http.StatusOK {
		t.Fatalf("second clear: %d %s", code, body)
	}
	res = struct {
		Cleared   int `json:"cleared"`
		Kept      int `json:"kept"`
		Remaining int `json:"remaining"`
	}{}
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatal(err)
	}
	if res.Cleared != 0 || res.Kept != protectedCount || res.Remaining != protectedCount {
		t.Fatalf("second clear response = %s", body)
	}
	if h.store.Count() != protectedCount || keptClosed != 0 || h.gate.Tracker().Count() != 1 {
		t.Fatalf("second clear changed state: rules=%d keptClosed=%d tracked=%d",
			h.store.Count(), keptClosed, h.gate.Tracker().Count())
	}

	// The protected set is still advertised after the clear.
	code, body = h.get(t, "/api/rules")
	if code != http.StatusOK {
		t.Fatalf("rules after clear: %d %s", code, body)
	}
	listResp = struct {
		Rules        []rules.Rule `json:"rules"`
		ProtectedIDs []string     `json:"protected_ids"`
	}{}
	if err := json.Unmarshal(body, &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Rules) != protectedCount || len(listResp.ProtectedIDs) != protectedCount {
		t.Fatalf("rules after clear = %s", body)
	}
}

func TestRulesClearOnEmptyStore(t *testing.T) {
	h := newHarness(t)
	code, body := h.do(t, http.MethodPost, "/api/rules/clear", `{}`)
	if code != http.StatusOK {
		t.Fatalf("clear empty store: %d %s", code, body)
	}
	var res struct {
		Cleared   int `json:"cleared"`
		Remaining int `json:"remaining"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatal(err)
	}
	if res.Cleared != 0 || res.Remaining != 0 {
		t.Fatalf("clear response = %s", body)
	}
	if h.store.Count() != 0 {
		t.Fatalf("store count = %d", h.store.Count())
	}
	// Nothing is protected, and the badge feed must still be an empty array.
	code, body = h.get(t, "/api/rules")
	if code != http.StatusOK || !strings.Contains(string(body), `"rules":[]`) || !strings.Contains(string(body), `"protected_ids":[]`) {
		t.Fatalf("empty rules list: %d %s", code, body)
	}
}

func TestApproveClearsQueueAndAddsRule(t *testing.T) {
	h := newHarness(t)
	item, err := h.queue.Enqueue(queue.Event{
		SrcIP: "192.0.2.1", Host: "www.example.com", DstIP: "203.0.113.9",
		DstPort: 443, Proto: "tcp", Attribution: "tls_sni",
	})
	if err != nil {
		t.Fatal(err)
	}
	code, body := h.get(t, "/api/queue?group=etld")
	if code != 200 || !strings.Contains(string(body), "example.com") {
		t.Fatalf("queue groups: %d %s", code, body)
	}
	payload := `{"key":"` + item.Key + `","match_type":"domain_suffix","pattern":"example.com","action":"exit-default","ttl_seconds":3600}`
	code, body = h.do(t, http.MethodPost, "/api/queue/approve", payload)
	if code != 200 {
		t.Fatalf("approve: %d %s", code, body)
	}
	var resp approveResp
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Rule.Pattern != "example.com" || resp.Cleared != 1 || resp.Rule.ExpiresAt == 0 {
		t.Fatalf("response = %+v", resp)
	}
	if h.queue.Len() != 0 || h.store.Count() != 1 {
		t.Fatalf("queue=%d rules=%d", h.queue.Len(), h.store.Count())
	}

	// Unknown action is rejected.
	_, _ = h.queue.Enqueue(queue.Event{SrcIP: "192.0.2.2", Host: "x.example.net", DstIP: "203.0.113.10", DstPort: 443, Proto: "tcp", Attribution: "tls_sni"})
	code, _ = h.do(t, http.MethodPost, "/api/queue/approve", `{"src_ip":"192.0.2.2","host":"x.example.net","dst_ip":"203.0.113.10","item_dst_port":443,"item_proto":"tcp","match_type":"domain","pattern":"x.example.net","action":"exit-unknown"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("unknown action code = %d", code)
	}

	// Cleared by key.
	code, body = h.do(t, http.MethodPost, "/api/queue/clear", `{}`)
	if code != 200 || !strings.Contains(string(body), `"cleared":true`) {
		t.Fatalf("clear: %d %s", code, body)
	}
	if h.queue.Len() != 0 {
		t.Fatal("queue not cleared")
	}
}

func TestApproveDenyAndRulesCRUD(t *testing.T) {
	h := newHarness(t)
	code, body := h.do(t, http.MethodPost, "/api/rules", `{"match_type":"domain","pattern":"Blocked.Example.COM","action":"exit-deny"}`)
	if code != http.StatusCreated {
		t.Fatalf("add rule: %d %s", code, body)
	}
	var rule rules.Rule
	if err := json.Unmarshal(body, &rule); err != nil {
		t.Fatal(err)
	}
	if rule.Pattern != "blocked.example.com" || rule.ID == "" {
		t.Fatalf("rule = %+v", rule)
	}
	code, body = h.get(t, "/api/rules")
	if code != 200 || !strings.Contains(string(body), rule.ID) {
		t.Fatalf("list rules: %d %s", code, body)
	}

	var closed int
	h.gate.Tracker().Register(gate.ConnInfo{RuleID: rule.ID, Proto: "tcp", SrcIP: "192.0.2.9"}, func() { closed++ })
	code, body = h.get(t, "/api/connections")
	if code != 200 || !strings.Contains(string(body), `"proto":"tcp"`) {
		t.Fatalf("connections: %d %s", code, body)
	}
	code, _ = h.do(t, http.MethodDelete, "/api/rules/"+rule.ID, "")
	if code != 200 {
		t.Fatalf("delete rule: %d", code)
	}
	if h.store.Count() != 0 {
		t.Fatal("rule not removed")
	}
	if closed != 1 || h.gate.Tracker().Count() != 0 {
		t.Fatalf("rule revoke did not close connection: closed=%d tracked=%d", closed, h.gate.Tracker().Count())
	}
	code, _ = h.do(t, http.MethodDelete, "/api/rules/"+rule.ID, "")
	if code != http.StatusNotFound {
		t.Fatalf("delete missing rule: %d", code)
	}

	// Manual connection close endpoint.
	id := h.gate.Tracker().Register(gate.ConnInfo{Proto: "tcp", SrcIP: "192.0.2.11"}, func() { closed++ })
	code, _ = h.do(t, http.MethodDelete, "/api/connections/"+id, "")
	if code != 200 || closed != 2 {
		t.Fatalf("close conn: %d closed=%d", code, closed)
	}
	code, _ = h.do(t, http.MethodDelete, "/api/connections/"+id, "")
	if code != http.StatusNotFound {
		t.Fatalf("close missing conn: %d", code)
	}
}

func TestSettingsAndSync(t *testing.T) {
	h := newHarness(t)
	code, body := h.do(t, http.MethodPost, "/api/settings", `{"force_quic_reject":true}`)
	if code != 200 || !strings.Contains(string(body), `"force_quic_reject":true`) {
		t.Fatalf("settings: %d %s", code, body)
	}
	if !h.gate.ForceQUICReject() {
		t.Fatal("toggle not applied")
	}
	if _, err := h.store.Add(rules.Rule{MatchType: rules.MatchDomain, Pattern: "sync.example.com", Action: "exit-default"}); err != nil {
		t.Fatal(err)
	}
	code, body = h.do(t, http.MethodPost, "/api/sync", "")
	if code != 200 {
		t.Fatalf("sync: %d %s", code, body)
	}
	var res rules.SyncResult
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatal(err)
	}
	if res.Total != 1 || res.Files["exit-default"] != 1 || res.Verified {
		t.Fatalf("sync result = %+v", res)
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(h.queue.Path()), "rules", "exit-default.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "DOMAIN,sync.example.com\n" {
		t.Fatalf("rule file = %q", raw)
	}
}

func TestApproveByTupleAndIPOnlyDefault(t *testing.T) {
	h := newHarness(t)
	if _, err := h.queue.Enqueue(queue.Event{SrcIP: "192.0.2.3", DstIP: "198.51.100.7", DstPort: 443, Proto: "udp", Attribution: "ip_only"}); err != nil {
		t.Fatal(err)
	}
	payload := `{"src_ip":"192.0.2.3","dst_ip":"198.51.100.7","item_dst_port":443,"item_proto":"udp","action":"exit-deny"}`
	code, body := h.do(t, http.MethodPost, "/api/queue/approve", payload)
	if code != 200 {
		t.Fatalf("approve: %d %s", code, body)
	}
	var resp approveResp
	json.Unmarshal(body, &resp)
	if resp.Rule.MatchType != rules.MatchIPCIDR || resp.Rule.Pattern != "198.51.100.7/32" {
		t.Fatalf("rule = %+v", resp.Rule)
	}
	// Deny rule wins over the direct rule for the same flow.
	if _, err := h.store.Add(rules.Rule{MatchType: rules.MatchDomainSuffix, Pattern: "7", Action: "exit-direct"}); err != nil {
		t.Fatal(err)
	}
	rule, ok := h.store.Match(rules.Request{SrcIP: netip.MustParseAddr("192.0.2.3"), DstIP: netip.MustParseAddr("198.51.100.7"), DstPort: 443, Proto: "udp", Now: time.Now()})
	if !ok || rule.Action != rules.ActionDeny {
		t.Fatalf("deny did not win: %+v", rule)
	}
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func TestWildcardRuleAddPrunesQueueAndIPOnlySettings(t *testing.T) {
	h := newHarness(t)
	for _, host := range []string{"derp7h.tailscale.com", "derp26c.tailscale.com", "unrelated.example.net"} {
		if _, err := h.queue.Enqueue(queue.Event{
			SrcIP: "192.0.2.70", Host: host, DstIP: "203.0.113.70",
			DstPort: 443, Proto: "tcp", Attribution: "tls_sni",
		}); err != nil {
			t.Fatal(err)
		}
	}
	code, body := h.do(t, http.MethodPost, "/api/rules", `{"match_type":"domain_wildcard","pattern":"derp*.tailscale.com","action":"exit-default","note":"整组批准"}`)
	if code != http.StatusCreated {
		t.Fatalf("add wildcard: %d %s", code, body)
	}
	if h.queue.Len() != 1 {
		t.Fatalf("wildcard did not prune the pending group: %+v", h.queue.Items())
	}
	if items := h.queue.Items(); items[0].Host != "unrelated.example.net" {
		t.Fatalf("wrong item pruned: %+v", items)
	}

	// The status document exposes the current pure-IP policy.
	code, body = h.get(t, "/api/status")
	if code != 200 || !strings.Contains(string(body), `"ip_only_action":""`) {
		t.Fatalf("status: %d %s", code, body)
	}

	// Settings accepts a socks5 URL without an exits entry and reports it back.
	code, body = h.do(t, http.MethodPost, "/api/settings", `{"ip_only_action":"socks5://127.0.0.1:7898"}`)
	if code != 200 || !strings.Contains(string(body), `"ip_only_action":"socks5://127.0.0.1:7898"`) {
		t.Fatalf("settings: %d %s", code, body)
	}
	if got := h.gate.IPOnlyAction(); got != "socks5://127.0.0.1:7898" {
		t.Fatalf("gate policy = %q", got)
	}
	code, body = h.get(t, "/api/status")
	if code != 200 || !strings.Contains(string(body), `"ip_only_action":"socks5://127.0.0.1:7898"`) {
		t.Fatalf("status after settings: %d %s", code, body)
	}

	// Invalid values are rejected with a validation error.
	code, body = h.do(t, http.MethodPost, "/api/settings", `{"ip_only_action":"socks5://127.0.0.1"}`)
	if code != http.StatusBadRequest || !strings.Contains(string(body), "ip_only_action") {
		t.Fatalf("invalid settings: %d %s", code, body)
	}
	if got := h.gate.IPOnlyAction(); got != "socks5://127.0.0.1:7898" {
		t.Fatalf("invalid settings changed the gate: %q", got)
	}

	// Empty restores the strict whitelist.
	code, body = h.do(t, http.MethodPost, "/api/settings", `{"ip_only_action":""}`)
	if code != 200 || !strings.Contains(string(body), `"ip_only_action":""`) {
		t.Fatalf("reset settings: %d %s", code, body)
	}
	if got := h.gate.IPOnlyAction(); got != "" {
		t.Fatalf("gate policy after reset = %q", got)
	}

	// Invalid wildcard patterns never enter the store.
	code, body = h.do(t, http.MethodPost, "/api/rules", `{"match_type":"domain_wildcard","pattern":".bad","action":"exit-default"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("invalid wildcard accepted: %d %s", code, body)
	}
}

func TestStatusExposesWorkModeAndSTUNPolicy(t *testing.T) {
	h := newHarness(t)
	code, body := h.get(t, "/api/status")
	if code != 200 {
		t.Fatalf("status: %d %s", code, body)
	}
	var st statusResp
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatal(err)
	}
	if st.UnmatchedAction != "" || st.STUNAction != "" {
		t.Fatalf("defaults = %+v", st)
	}
	code, body = h.do(t, http.MethodPost, "/api/settings", `{"unmatched_action":"exit-default","stun_action":"exit-deny"}`)
	if code != 200 {
		t.Fatalf("settings: %d %s", code, body)
	}
	if !strings.Contains(string(body), `"unmatched_action":"exit-default"`) ||
		!strings.Contains(string(body), `"stun_action":"exit-deny"`) {
		t.Fatalf("settings response = %s", body)
	}
	code, body = h.get(t, "/api/status")
	if code != 200 || !strings.Contains(string(body), `"unmatched_action":"exit-default"`) ||
		!strings.Contains(string(body), `"stun_action":"exit-deny"`) {
		t.Fatalf("status after settings: %d %s", code, body)
	}
	if h.gate.UnmatchedAction() != "exit-default" || h.gate.STUNAction() != "exit-deny" {
		t.Fatalf("gate = %q / %q", h.gate.UnmatchedAction(), h.gate.STUNAction())
	}
}

func TestSettingsValidationIsAtomic(t *testing.T) {
	h := newHarness(t)
	// A valid ip_only_action next to an invalid unmatched_action must leave both
	// untouched.
	code, body := h.do(t, http.MethodPost, "/api/settings", `{"force_quic_reject":true,"ip_only_action":"exit-deny","unmatched_action":"exit-nope"}`)
	if code != http.StatusBadRequest || !strings.Contains(string(body), "unmatched_action") {
		t.Fatalf("invalid unmatched_action: %d %s", code, body)
	}
	if h.gate.ForceQUICReject() {
		t.Fatal("force_quic_reject was applied despite a rejected request")
	}
	if h.gate.IPOnlyAction() != "" || h.gate.UnmatchedAction() != "" || h.gate.STUNAction() != "" {
		t.Fatalf("state changed: %q %q %q", h.gate.IPOnlyAction(), h.gate.UnmatchedAction(), h.gate.STUNAction())
	}

	// Same for stun_action.
	code, body = h.do(t, http.MethodPost, "/api/settings", `{"ip_only_action":"exit-direct","stun_action":"socks5://127.0.0.1"}`)
	if code != http.StatusBadRequest || !strings.Contains(string(body), "stun_action") {
		t.Fatalf("invalid stun_action: %d %s", code, body)
	}
	if h.gate.IPOnlyAction() != "" {
		t.Fatalf("ip_only_action applied: %q", h.gate.IPOnlyAction())
	}

	// Unknown handles stay 400 for every action field.
	for _, payload := range []string{
		`{"unmatched_action":"127.0.0.1:7898"}`,
		`{"stun_action":"http://127.0.0.1:7898"}`,
	} {
		code, body = h.do(t, http.MethodPost, "/api/settings", payload)
		if code != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", payload, code, body)
		}
	}
}

func TestSettingsPersistToRuntimeJSON(t *testing.T) {
	h := newHarness(t)
	code, body := h.do(t, http.MethodPost, "/api/settings", `{"force_quic_reject":true,"ip_only_action":"socks5://127.0.0.1:7898","unmatched_action":"exit-default","stun_action":"exit-deny"}`)
	if code != 200 {
		t.Fatalf("settings: %d %s", code, body)
	}
	rs, ok, err := config.LoadRuntimeSettings(h.rtPath)
	if err != nil || !ok {
		t.Fatalf("runtime.json: ok=%v err=%v", ok, err)
	}
	if rs.ForceQUICReject == nil || !*rs.ForceQUICReject {
		t.Fatalf("force_quic_reject = %v", rs.ForceQUICReject)
	}
	if rs.IPOnlyAction == nil || *rs.IPOnlyAction != "socks5://127.0.0.1:7898" {
		t.Fatalf("ip_only_action = %v", rs.IPOnlyAction)
	}
	if rs.UnmatchedAction == nil || *rs.UnmatchedAction != "exit-default" {
		t.Fatalf("unmatched_action = %v", rs.UnmatchedAction)
	}
	if rs.STUNAction == nil || *rs.STUNAction != "exit-deny" {
		t.Fatalf("stun_action = %v", rs.STUNAction)
	}
	// The whole document is rewritten, so clearing a policy persists the empty
	// string instead of leaving a stale value behind.
	code, body = h.do(t, http.MethodPost, "/api/settings", `{"unmatched_action":""}`)
	if code != 200 {
		t.Fatalf("clear: %d %s", code, body)
	}
	rs, _, err = config.LoadRuntimeSettings(h.rtPath)
	if err != nil {
		t.Fatal(err)
	}
	if rs.UnmatchedAction == nil || *rs.UnmatchedAction != "" {
		t.Fatalf("unmatched_action after clear = %v", rs.UnmatchedAction)
	}
	if rs.IPOnlyAction == nil || *rs.IPOnlyAction != "socks5://127.0.0.1:7898" {
		t.Fatalf("ip_only_action lost after unrelated update: %v", rs.IPOnlyAction)
	}
	if rs.STUNAction == nil || *rs.STUNAction != "exit-deny" {
		t.Fatalf("stun_action lost after unrelated update: %v", rs.STUNAction)
	}
}

func TestWorkModeToggleKeepsConnectionsOpen(t *testing.T) {
	h := newHarness(t)
	var closed int
	id := h.gate.Tracker().Register(gate.ConnInfo{RuleID: "abc123", Proto: "tcp", SrcIP: "192.0.2.120", Host: "live.example.com"}, func() { closed++ })

	code, body := h.do(t, http.MethodPost, "/api/settings", `{"unmatched_action":"socks5://127.0.0.1:7898"}`)
	if code != 200 {
		t.Fatalf("enable bypass: %d %s", code, body)
	}
	if h.gate.Tracker().Count() != 1 || closed != 0 {
		t.Fatalf("existing connection was touched: tracked=%d closed=%d", h.gate.Tracker().Count(), closed)
	}

	code, body = h.do(t, http.MethodPost, "/api/settings", `{"unmatched_action":""}`)
	if code != 200 {
		t.Fatalf("strict mode: %d %s", code, body)
	}
	if h.gate.Tracker().Count() != 1 || closed != 0 {
		t.Fatalf("existing connection was closed on toggle: tracked=%d closed=%d", h.gate.Tracker().Count(), closed)
	}
	// An explicit close still works, so the tracker is intact, not frozen.
	if !h.gate.Tracker().Close(id) || closed != 1 {
		t.Fatalf("explicit close failed: closed=%d", closed)
	}
}

func TestGroupSuffixRulePrunesEveryPendingSubdomain(t *testing.T) {
	h := newHarness(t)
	for _, host := range []string{"a.example.org", "b.example.org", "c.other.org"} {
		if _, err := h.queue.Enqueue(queue.Event{
			SrcIP: "192.0.2.71", Host: host, DstIP: "203.0.113.71",
			DstPort: 443, Proto: "tcp", Attribution: "tls_sni",
		}); err != nil {
			t.Fatal(err)
		}
	}
	code, body := h.do(t, http.MethodPost, "/api/rules", `{"match_type":"domain_suffix","pattern":"example.org","action":"exit-default","note":"整组批准"}`)
	if code != http.StatusCreated {
		t.Fatalf("group add: %d %s", code, body)
	}
	if h.queue.Len() != 1 {
		t.Fatalf("group rule did not prune all subdomains: %+v", h.queue.Items())
	}
}

// ----------------------------------------------------------------- sandbox API

// sandboxRunner records every script invocation so the tests can assert the
// exact argv the HTTP layer produced (no shell, no string concatenation).
type sandboxRunner struct {
	mu    sync.Mutex
	calls [][]string
	out   []byte
	err   error
}

func (r *sandboxRunner) run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, append([]string{name}, args...))
	return r.out, r.err
}

func (r *sandboxRunner) reset(out []byte, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = nil
	r.out = out
	r.err = err
}

func (r *sandboxRunner) snapshot() [][]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([][]string, len(r.calls))
	copy(out, r.calls)
	return out
}

func (r *sandboxRunner) last(t *testing.T) []string {
	t.Helper()
	calls := r.snapshot()
	if len(calls) == 0 {
		t.Fatal("script was never invoked")
	}
	return calls[len(calls)-1]
}

// attachSandbox turns sandbox management on for the harness: a temp conf and
// lease file, a stub script runner and a canned neighbour table.
func attachSandbox(t *testing.T, h *harness, conf, leases, neigh string) (*sandbox.Manager, *sandboxRunner) {
	t.Helper()
	dir := filepath.Dir(h.queue.Path())
	h.api.cfg.Sandbox.Enabled = true
	h.api.cfg.Sandbox.ScriptPath = "/usr/sbin/sni-gate-fw.sh"
	h.api.cfg.Sandbox.ConfPath = filepath.Join(dir, "sandbox-cidrs.conf")
	h.api.cfg.Sandbox.LeasesPath = filepath.Join(dir, "dhcp.leases")
	h.api.cfg.Sandbox.Interface = "eth0"
	if conf != "" {
		if err := os.WriteFile(h.api.cfg.Sandbox.ConfPath, []byte(conf), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if leases != "" {
		if err := os.WriteFile(h.api.cfg.Sandbox.LeasesPath, []byte(leases), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m := sandbox.New(h.api.cfg.Sandbox)
	runner := &sandboxRunner{out: []byte("  sni-gate-fw.sh: apply 完成\n")}
	m.SetRunner(runner.run)
	m.SetReaders(nil, func(context.Context) ([]byte, error) { return []byte(neigh), nil })
	m.SetTailscaleReader(func(context.Context) ([]byte, error) { return nil, nil })
	h.api.SetSandbox(m)
	return m, runner
}

const testNeigh = `10.0.1.11 dev eth0 lladdr aa:bb:cc:dd:ee:11 REACHABLE
10.0.1.12 dev eth0 lladdr aa:bb:cc:dd:ee:12 STALE
10.0.2.5 dev eth0 lladdr aa:bb:cc:dd:ee:55 REACHABLE
10.0.0.1 dev eth0 lladdr aa:bb:cc:dd:ee:01 REACHABLE`

func TestSandboxDisabled(t *testing.T) {
	h := newHarness(t)
	if h.api.sandbox != nil {
		t.Fatal("sandbox must be off unless SetSandbox is called")
	}

	code, body := h.get(t, "/api/sandbox")
	if code != http.StatusOK {
		t.Fatalf("GET /api/sandbox = %d %s", code, body)
	}
	var snap sandbox.Snapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Enabled {
		t.Fatalf("enabled must be false: %s", body)
	}
	if snap.Entries == nil || len(snap.Entries) != 0 || snap.Devices == nil || len(snap.Devices) != 0 {
		t.Fatalf("disabled snapshot must carry empty arrays: %s", body)
	}
	if !strings.Contains(string(body), `"entries":[]`) || !strings.Contains(string(body), `"devices":[]`) {
		t.Fatalf("disabled body = %s", body)
	}

	// Every mutation is refused with the documented message.
	for _, path := range []string{"/api/sandbox/add", "/api/sandbox/delete", "/api/sandbox/apply"} {
		code, body = h.do(t, http.MethodPost, path, `{"cidr":"10.0.1.11"}`)
		if code != http.StatusBadRequest || !strings.Contains(string(body), "sandbox management is not enabled") {
			t.Fatalf("%s while disabled: %d %s", path, code, body)
		}
	}

	code, body = h.get(t, "/api/status")
	if code != http.StatusOK || !strings.Contains(string(body), `"sandbox_enabled":false`) ||
		!strings.Contains(string(body), `"sandbox_count":0`) {
		t.Fatalf("status while disabled: %d %s", code, body)
	}
}

func TestSandboxSnapshotAndCallerIP(t *testing.T) {
	h := newHarness(t)
	m, _ := attachSandbox(t, h, "10.0.1.0/24\n10.0.1.11/32 aa:bb:cc:dd:ee:11\n", "", testNeigh)
	if got := m.Count(); got != 2 {
		t.Fatalf("Count = %d", got)
	}

	code, body := h.doWith(t, http.MethodGet, "/api/sandbox", "",
		map[string]string{"X-Forwarded-For": "  10.0.1.12 , 10.0.0.1"})
	if code != http.StatusOK {
		t.Fatalf("GET: %d %s", code, body)
	}
	var snap sandbox.Snapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		t.Fatal(err)
	}
	if !snap.Enabled {
		t.Fatalf("enabled = false: %s", body)
	}
	if snap.CallerIP != "10.0.1.12" {
		t.Fatalf("caller_ip = %q", snap.CallerIP)
	}
	if len(snap.ProtectedIPs) != 1 || snap.ProtectedIPs[0] != "10.0.0.1" {
		t.Fatalf("protected = %v", snap.ProtectedIPs)
	}
	if len(snap.Entries) != 2 {
		t.Fatalf("entries = %+v", snap.Entries)
	}
	if len(snap.Devices) != 3 {
		t.Fatalf("devices (protected 10.0.0.1 must be hidden) = %+v", snap.Devices)
	}
	var caller, lan *sandbox.Device
	for i := range snap.Devices {
		switch snap.Devices[i].IP {
		case "10.0.1.12":
			caller = &snap.Devices[i]
		case "10.0.1.11":
			lan = &snap.Devices[i]
		}
	}
	if caller == nil || !caller.IsCaller || !caller.InSandbox || caller.MatchedCIDR != "10.0.1.0/24" {
		t.Fatalf("caller device = %+v", caller)
	}
	if lan == nil || lan.IsCaller || lan.MatchedCIDR != "10.0.1.11/32" {
		t.Fatalf("lan device = %+v", lan)
	}
	outside := snap.Devices[2]
	if outside.IP != "10.0.2.5" || outside.InSandbox {
		t.Fatalf("outside device = %+v", outside)
	}

	// Status exposes the entry count without re-reading the firewall.
	code, body = h.get(t, "/api/status")
	if code != http.StatusOK || !strings.Contains(string(body), `"sandbox_enabled":true`) ||
		!strings.Contains(string(body), `"sandbox_count":2`) {
		t.Fatalf("status: %d %s", code, body)
	}

	// A direct request has no XFF: RemoteAddr (the test client) is the caller.
	code, body = h.get(t, "/api/sandbox")
	if code != http.StatusOK {
		t.Fatalf("GET direct: %d %s", code, body)
	}
	snap = sandbox.Snapshot{}
	if err := json.Unmarshal(body, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.CallerIP != "127.0.0.1" {
		t.Fatalf("caller_ip from RemoteAddr = %q", snap.CallerIP)
	}

	// A garbage XFF entry is skipped; the first valid address wins even when
	// the header carries an IPv6 with brackets.
	code, body = h.doWith(t, http.MethodGet, "/api/sandbox", "",
		map[string]string{"X-Forwarded-For": "unknown, [fd00::12], 10.0.1.99"})
	if code != http.StatusOK {
		t.Fatalf("GET xff: %d %s", code, body)
	}
	snap = sandbox.Snapshot{}
	if err := json.Unmarshal(body, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.CallerIP != "fd00::12" {
		t.Fatalf("caller_ip = %q", snap.CallerIP)
	}
	// An IPv6 caller never matches an IPv4 device, and nothing panics.
	for _, d := range snap.Devices {
		if d.IsCaller {
			t.Fatalf("IPv6 caller matched %+v", d)
		}
	}
}

func TestSandboxMutations(t *testing.T) {
	h := newHarness(t)
	m, runner := attachSandbox(t, h, "10.0.1.0/24\n", "", testNeigh)

	// Add a bare host: canonicalised to /32, no MAC argument.
	runner.reset([]byte("sni-gate-fw.sh: apply 完成\n"), nil)
	code, body := h.doWith(t, http.MethodPost, "/api/sandbox/add", `{"cidr":"10.0.2.21","mac":""}`,
		map[string]string{"X-Forwarded-For": "10.0.1.12"})
	if code != http.StatusOK {
		t.Fatalf("add host: %d %s", code, body)
	}
	if got := runner.last(t); strings.Join(got, " ") != "/usr/sbin/sni-gate-fw.sh add-cidr 10.0.2.21/32" {
		t.Fatalf("add host argv = %v", got)
	}
	var snap sandbox.Snapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Output != "sni-gate-fw.sh: apply 完成" || snap.CallerIP != "10.0.1.12" {
		t.Fatalf("snapshot after add = %+v", snap)
	}

	// Add a subnet with an explicit MAC: both are passed through.
	runner.reset(nil, nil)
	code, body = h.do(t, http.MethodPost, "/api/sandbox/add", `{"cidr":"10.0.2.5/24","mac":"AA:BB:CC:DD:EE:55"}`)
	if code != http.StatusOK {
		t.Fatalf("add subnet: %d %s", code, body)
	}
	if got := runner.last(t); strings.Join(got, " ") != "/usr/sbin/sni-gate-fw.sh add-cidr 10.0.2.0/24 aa:bb:cc:dd:ee:55" {
		t.Fatalf("add subnet argv = %v", got)
	}

	// Protected, too wide, IPv6 and junk inputs are rejected before the script
	// runs — and the message is the validation reason.
	bad := []struct {
		payload string
		want    string
	}{
		{`{"cidr":"10.0.0.0/24"}`, "protected address 10.0.0.1"},
		{`{"cidr":"10.0.0.1/32"}`, "protected address"},
		{`{"cidr":"10.0.0.0/15"}`, "16..32"},
		{`{"cidr":"0.0.0.0/0"}`, "16..32"},
		{`{"cidr":"8.8.8.0/24"}`, "不是内网"},
		{`{"cidr":"fd00::/64"}`, "IPv4"},
		{`{"cidr":"10.0.1.1;reboot"}`, "不是合法"},
		{`{"cidr":""}`, "不能为空"},
		{`{"cidr":"10.0.1.21","mac":"aa:bb:cc:dd"}`, "不是合法"},
		{`{"cidr":"10.0.1.21","mac":"$(reboot)"}`, "不是合法"},
	}
	for _, c := range bad {
		runner.reset(nil, nil)
		code, body = h.do(t, http.MethodPost, "/api/sandbox/add", c.payload)
		if code != http.StatusBadRequest {
			t.Fatalf("%s: code %d %s", c.payload, code, body)
		}
		if !strings.Contains(string(body), c.want) {
			t.Fatalf("%s: body %s does not mention %q", c.payload, body, c.want)
		}
		if calls := runner.snapshot(); len(calls) != 0 {
			t.Fatalf("%s reached the script: %v", c.payload, calls)
		}
	}
	// Malformed JSON is a 400 too.
	code, body = h.do(t, http.MethodPost, "/api/sandbox/add", `{`)
	if code != http.StatusBadRequest || !strings.Contains(string(body), "invalid JSON") {
		t.Fatalf("bad json: %d %s", code, body)
	}

	// Delete canonicalises the CIDR and is allowed for protected ranges.
	runner.reset(nil, nil)
	code, body = h.do(t, http.MethodPost, "/api/sandbox/delete", `{"cidr":"10.0.1.7/24"}`)
	if code != http.StatusOK {
		t.Fatalf("delete: %d %s", code, body)
	}
	if got := runner.last(t); strings.Join(got, " ") != "/usr/sbin/sni-gate-fw.sh del-cidr 10.0.1.0/24" {
		t.Fatalf("delete argv = %v", got)
	}
	runner.reset(nil, nil)
	code, body = h.do(t, http.MethodPost, "/api/sandbox/delete", `{"cidr":"10.0.0.1/32"}`)
	if code != http.StatusOK {
		t.Fatalf("protected delete must be allowed: %d %s", code, body)
	}
	runner.reset(nil, nil)
	code, body = h.do(t, http.MethodPost, "/api/sandbox/delete", `{"cidr":"nope"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("bad delete cidr: %d %s", code, body)
	}
	if calls := runner.snapshot(); len(calls) != 0 {
		t.Fatalf("bad delete reached the script: %v", calls)
	}

	// Apply re-runs the script and returns the trimmed summary.
	runner.reset([]byte("\n IPv6 按 MAC 阻断: 3 条 \n"), nil)
	code, body = h.do(t, http.MethodPost, "/api/sandbox/apply", "")
	if code != http.StatusOK {
		t.Fatalf("apply: %d %s", code, body)
	}
	if got := runner.last(t); strings.Join(got, " ") != "/usr/sbin/sni-gate-fw.sh apply" {
		t.Fatalf("apply argv = %v", got)
	}
	snap = sandbox.Snapshot{}
	if err := json.Unmarshal(body, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Output != "IPv6 按 MAC 阻断: 3 条" {
		t.Fatalf("apply output = %q", snap.Output)
	}

	// A failing script is a backend error (502), never a silent success.
	runner.reset([]byte("ip6tables: not found\n"), errors.New("exit status 1"))
	code, body = h.do(t, http.MethodPost, "/api/sandbox/apply", "")
	if code != http.StatusBadGateway {
		t.Fatalf("failing apply: %d %s", code, body)
	}
	if !strings.Contains(string(body), "apply") {
		t.Fatalf("failure body lacks context: %s", body)
	}
	if m.Count() != 1 {
		t.Fatalf("stub conf changed unexpectedly: %d", m.Count())
	}
}

func TestIndexHasSandboxTab(t *testing.T) {
	h := newHarness(t)
	res, err := http.Get(h.srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	page, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 {
		t.Fatalf("index status = %d", res.StatusCode)
	}
	for _, marker := range []string{
		`data-tab="sandbox"`,
		`id="badge-sandbox"`,
		`id="tab-sandbox"`,
		`id="sandbox-cidr"`,
		`placeholder="10.0.1.11 / 10.0.1.0/24 / 100.64.1.10"`,
		`id="sandbox-mac"`,
		`placeholder="可选，留空自动发现"`,
		`id="sandbox-add"`,
		`id="sandbox-apply"`,
		`id="sandbox-refresh"`,
		`id="sandbox-hint"`,
		`id="sandbox-entries-body"`,
		`id="sandbox-search"`,
		`id="sandbox-devices-body"`,
		`沙箱范围`,
	} {
		if !strings.Contains(string(page), marker) {
			t.Fatalf("index missing %s", marker)
		}
	}

	jsRes, err := http.Get(h.srv.URL + "/app.js")
	if err != nil {
		t.Fatal(err)
	}
	defer jsRes.Body.Close()
	js, _ := io.ReadAll(jsRes.Body)
	for _, marker := range []string{
		"/api/sandbox",
		"/api/sandbox/add",
		"/api/sandbox/delete",
		"/api/sandbox/apply",
		"confirmSandboxAdd",
		"ipv6_macs",
		"in_sandbox",
		"matched_cidr",
		"flushSandboxRender",
	} {
		if !strings.Contains(string(js), marker) {
			t.Fatalf("app.js missing %s", marker)
		}
	}
}

func TestCallerIPNormalisation(t *testing.T) {
	cases := []struct {
		header string
		remote string
		want   string
	}{
		{header: "10.0.1.12", want: "10.0.1.12"},
		{header: "10.0.1.12, 10.0.0.1", want: "10.0.1.12"},
		{header: " 10.0.1.12 ,10.0.0.1", want: "10.0.1.12"},
		{header: "garbage, 10.0.1.33", want: "10.0.1.33"},
		{header: "[fd00::12]", want: "fd00::12"},
		{header: "[fd00::12]:4711", want: "fd00::12"},
		{header: "", remote: "192.0.2.7:5555", want: "192.0.2.7"},
		{header: "", remote: "[fd00::12]:5555", want: "fd00::12"},
		{header: "", remote: "not-a-host", want: ""},
		{header: "garbage", remote: "192.0.2.8:1", want: "192.0.2.8"},
	}
	for _, c := range cases {
		r := &http.Request{RemoteAddr: c.remote, Header: http.Header{}}
		if c.header != "" {
			r.Header.Set("X-Forwarded-For", c.header)
		}
		if got := callerIP(r); got != c.want {
			t.Fatalf("callerIP(xff=%q, remote=%q) = %q want %q", c.header, c.remote, got, c.want)
		}
	}
	if got := callerIP(nil); got != "" {
		t.Fatalf("callerIP(nil) = %q", got)
	}
}

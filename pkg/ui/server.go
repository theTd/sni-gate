// Package ui serves the embedded single-page control panel and JSON API.
package ui

import (
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"sni-gate/pkg/config"
	"sni-gate/pkg/gate"
	"sni-gate/pkg/queue"
	"sni-gate/pkg/rules"
	"sni-gate/pkg/sandbox"
)

//go:embed static
var staticFS embed.FS

// Server wires the API to the rule store, queue, gate and exporter.
type Server struct {
	cfg      config.Config
	store    *rules.Store
	queue    *queue.Queue
	gate     *gate.Gate
	tracker  *gate.Tracker
	exporter *rules.Exporter
	log      *slog.Logger
	started  time.Time
	handler  http.Handler
	// runtimePath is the JSON file the settings endpoint persists to (empty
	// disables persistence, e.g. in tests).
	runtimePath string
	// settingsMu serializes settings mutations plus the runtime.json write so
	// two concurrent POSTs cannot interleave gate updates or lose a field.
	settingsMu sync.Mutex
	// syncMu serializes every export (auto sync on mutations and /api/sync) so
	// concurrent approvals cannot interleave provider file writes or PUTs.
	syncMu sync.Mutex
	// sandbox is nil when sandbox management is disabled: every sandbox endpoint
	// then reports "not enabled" instead of touching the firewall.
	sandbox *sandbox.Manager
}

// New builds the HTTP server. exporter may be nil to disable sync.
func New(cfg config.Config, store *rules.Store, q *queue.Queue, g *gate.Gate, exporter *rules.Exporter, log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	s := &Server{
		cfg:      cfg,
		store:    store,
		queue:    q,
		gate:     g,
		tracker:  g.Tracker(),
		exporter: exporter,
		log:      log,
		started:  time.Now(),
	}
	s.handler = s.routes()
	return s
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler { return s.handler }

// SetRuntimePath enables persistence of runtime settings to path. Call it once
// before serving; an empty path keeps the settings in memory only.
func (s *Server) SetRuntimePath(path string) { s.runtimePath = path }

// SetSandbox attaches sandbox scope management. Call it once before serving;
// leaving it nil keeps the sandbox tab read-only ("management not enabled"),
// which is the default so ui.New keeps its signature.
func (s *Server) SetSandbox(m *sandbox.Manager) { s.sandbox = m }

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("GET /api/queue", s.handleQueue)
	mux.HandleFunc("POST /api/queue/approve", s.handleApprove)
	mux.HandleFunc("POST /api/queue/clear", s.handleQueueClear)
	mux.HandleFunc("GET /api/rules", s.handleRulesList)
	mux.HandleFunc("POST /api/rules", s.handleRuleAdd)
	mux.HandleFunc("POST /api/rules/clear", s.handleRulesClear)
	mux.HandleFunc("DELETE /api/rules/{id}", s.handleRuleDelete)
	mux.HandleFunc("GET /api/connections", s.handleConnections)
	mux.HandleFunc("DELETE /api/connections/{id}", s.handleConnClose)
	mux.HandleFunc("POST /api/sync", s.handleSync)
	mux.HandleFunc("POST /api/settings", s.handleSettings)
	mux.HandleFunc("GET /api/sandbox", s.handleSandbox)
	mux.HandleFunc("POST /api/sandbox/add", s.handleSandboxAdd)
	mux.HandleFunc("POST /api/sandbox/delete", s.handleSandboxDelete)
	mux.HandleFunc("POST /api/sandbox/apply", s.handleSandboxApply)

	static, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	index, err := fs.ReadFile(static, "index.html")
	if err != nil {
		panic(err)
	}
	files := http.FileServer(http.FS(static))
	mux.Handle("GET /", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(index)
			return
		}
		files.ServeHTTP(w, r)
	}))
	return securityHeaders(mux)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

type statusResp struct {
	UptimeSeconds      int64    `json:"uptime_seconds"`
	ActiveConnections  int      `json:"active_connections"`
	Pending            int      `json:"pending"`
	Rules              int      `json:"rules"`
	Exits              []string `json:"exits"`
	ForceQUICReject    bool     `json:"force_quic_reject"`
	IPOnlyAction       string   `json:"ip_only_action"`
	UnmatchedAction    string   `json:"unmatched_action"`
	STUNAction         string   `json:"stun_action"`
	SyncEnabled        bool     `json:"sync_enabled"`
	DefaultDirectCount int      `json:"default_direct_count"`
	SandboxEnabled     bool     `json:"sandbox_enabled"`
	SandboxCount       int      `json:"sandbox_count"`
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	st := statusResp{
		UptimeSeconds:      int64(time.Since(s.started).Seconds()),
		ActiveConnections:  s.tracker.Count(),
		Pending:            s.queue.Len(),
		Rules:              s.store.Count(),
		Exits:              s.cfg.KnownExits(),
		ForceQUICReject:    s.gate.ForceQUICReject(),
		IPOnlyAction:       s.gate.IPOnlyAction(),
		UnmatchedAction:    s.gate.UnmatchedAction(),
		STUNAction:         s.gate.STUNAction(),
		SyncEnabled:        s.exporter != nil && s.exporter.API != "",
		DefaultDirectCount: s.gate.DefaultDirectCount(),
	}
	if s.sandbox != nil {
		st.SandboxEnabled = true
		st.SandboxCount = s.sandbox.Count()
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleQueue(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Query().Get("group") {
	case "etld", "1":
		writeJSON(w, http.StatusOK, map[string]any{"groups": s.queue.Groups()})
	default:
		writeJSON(w, http.StatusOK, map[string]any{"items": s.queue.Items()})
	}
}

type approveReq struct {
	Key         string `json:"key"`
	SrcIP       string `json:"src_ip"`
	Host        string `json:"host"`
	DstIP       string `json:"dst_ip"`
	ItemDstPort int    `json:"item_dst_port"`
	ItemProto   string `json:"item_proto"`

	MatchType  rules.MatchType `json:"match_type"`
	Pattern    string          `json:"pattern"`
	Action     string          `json:"action"`
	TTLSeconds int64           `json:"ttl_seconds"`
	DstPort    int             `json:"dst_port"`
	Proto      string          `json:"proto"`
	SrcCIDR    string          `json:"src_cidr"`
	Note       string          `json:"note"`
	SyncMihomo bool            `json:"sync_mihomo"`
}

type approveResp struct {
	Rule      rules.Rule        `json:"rule"`
	Cleared   int               `json:"cleared"`
	Sync      *rules.SyncResult `json:"sync,omitempty"`
	SyncError string            `json:"sync_error,omitempty"`
}

func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request) {
	var req approveReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	item, ok := s.findItem(req)
	if !ok {
		writeError(w, http.StatusNotFound, "pending item not found")
		return
	}
	if !slices.Contains(s.cfg.KnownExits(), req.Action) {
		writeError(w, http.StatusBadRequest, "unknown action "+req.Action)
		return
	}
	mt := req.MatchType
	pattern := req.Pattern
	if mt == "" {
		switch {
		case item.Host != "":
			mt = rules.MatchDomainSuffix
			pattern = item.ETLDPlusOne
		case item.DstIP != "":
			mt = rules.MatchIPCIDR
			pattern = item.DstIP + "/32"
		}
	}
	if pattern == "" {
		switch mt {
		case rules.MatchIPCIDR:
			pattern = item.DstIP + "/32"
		default:
			pattern = item.Host
		}
	}
	if pattern == "" {
		writeError(w, http.StatusBadRequest, "pattern is required")
		return
	}
	rule := rules.Rule{
		MatchType: mt,
		Pattern:   pattern,
		Action:    req.Action,
		DstPort:   req.DstPort,
		Proto:     req.Proto,
		SrcCIDR:   req.SrcCIDR,
		Note:      req.Note,
	}
	if req.TTLSeconds < 0 || req.TTLSeconds > 10*365*24*3600 {
		writeError(w, http.StatusBadRequest, "ttl_seconds out of range")
		return
	}
	if req.TTLSeconds > 0 {
		rule.ExpiresAt = time.Now().Add(time.Duration(req.TTLSeconds) * time.Second).Unix()
	}
	added, err := s.store.Add(rule)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	cleared, err := s.queue.ClearMatched(added)
	if err != nil {
		s.log.Error("clear matched queue", "err", err)
	}
	resp := approveResp{Rule: added, Cleared: cleared}
	if req.SyncMihomo {
		// The explicit request already exports (includeExpiring=true covers the
		// auto-sync's false) and reports the result back in the response.
		s.syncInto(&resp)
	} else {
		s.autoSync("approve")
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) findItem(req approveReq) (queue.Item, bool) {
	for _, it := range s.queue.Items() {
		if req.Key != "" {
			if it.Key == req.Key {
				return it, true
			}
			continue
		}
		if it.SrcIP == req.SrcIP && it.Host == req.Host && it.DstIP == req.DstIP &&
			it.DstPort == req.ItemDstPort && it.Proto == req.ItemProto {
			return it, true
		}
	}
	return queue.Item{}, false
}

func (s *Server) syncInto(resp *approveResp) {
	if s.exporter == nil {
		resp.SyncError = "sync not configured"
		return
	}
	s.syncMu.Lock()
	res, err := s.exporter.Export(s.store.List(), time.Now(), true)
	s.syncMu.Unlock()
	if err != nil {
		s.log.Warn("mihomo sync failed", "trigger", "approve", "err", err)
		resp.Sync = &res
		resp.SyncError = err.Error()
		return
	}
	resp.Sync = &res
}

// autoSync pushes the current rule set to Mihomo right after a mutation, so the
// rule-set:<exit> providers used by dns.nameserver-policy already reflect the
// change before the HTTP response returns. Failures are logged, never surfaced
// as mutation errors.
func (s *Server) autoSync(trigger string) {
	if s.exporter == nil {
		return
	}
	s.syncMu.Lock()
	_, err := s.exporter.Export(s.store.List(), time.Now(), false)
	s.syncMu.Unlock()
	if err != nil {
		s.log.Warn("mihomo auto sync failed", "trigger", trigger, "err", err)
	}
}

func (s *Server) handleQueueClear(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Key string `json:"key"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body)
	if body.Key != "" {
		removed, err := s.queue.ClearKey(body.Key)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"cleared": removed})
		return
	}
	if err := s.queue.ClearAll(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cleared": true})
}

func (s *Server) handleRulesList(w http.ResponseWriter, r *http.Request) {
	list := s.store.List()
	// protected_ids is the single source of truth the UI uses to badge the
	// DoH-blocking rules that "clear all rules" will keep. Always an array, so
	// an empty set still serializes as [].
	protectedIDs := []string{}
	for _, r := range list {
		if rules.IsDoHProtection(r) {
			protectedIDs = append(protectedIDs, r.ID)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"rules":         list,
		"now":           time.Now().Unix(),
		"protected_ids": protectedIDs,
	})
}

func (s *Server) handleRuleAdd(w http.ResponseWriter, r *http.Request) {
	var rule rules.Rule
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&rule); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if !slices.Contains(s.cfg.KnownExits(), rule.Action) {
		writeError(w, http.StatusBadRequest, "unknown action "+rule.Action)
		return
	}
	added, err := s.store.Add(rule)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if cleared, err := s.queue.ClearMatched(added); err != nil {
		s.log.Error("clear matched queue", "err", err)
	} else if cleared > 0 {
		s.log.Info("cleared resolved queue items", "rule", added.ID, "count", cleared)
	}
	s.autoSync("rule_add")
	writeJSON(w, http.StatusCreated, added)
}

// handleRulesClear removes every rule except the DoH-blocking baseline
// (rules.IsDoHProtection): clearing the panel must never reopen the router's
// DNS to DoH bypass. Clearing is a mutation like any other, so the reduced
// Mihomo providers are pushed before the response returns.
func (s *Server) handleRulesClear(w http.ResponseWriter, r *http.Request) {
	removed, err := s.store.ClearExcept(rules.IsDoHProtection)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.autoSync("rules_clear")
	kept := s.store.Count()
	writeJSON(w, http.StatusOK, map[string]any{
		"cleared":   len(removed),
		"kept":      kept,
		"remaining": kept,
	})
}

func (s *Server) handleRuleDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	removed, ok, err := s.store.Remove(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "rule not found")
		return
	}
	s.autoSync("rule_delete")
	writeJSON(w, http.StatusOK, map[string]any{"removed": removed})
}

func (s *Server) handleConnections(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"connections": s.tracker.List()})
}

func (s *Server) handleConnClose(w http.ResponseWriter, r *http.Request) {
	if s.tracker.Close(r.PathValue("id")) {
		writeJSON(w, http.StatusOK, map[string]any{"closed": true})
		return
	}
	writeError(w, http.StatusNotFound, "connection not found")
}

func (s *Server) handleSync(w http.ResponseWriter, r *http.Request) {
	if s.exporter == nil {
		writeError(w, http.StatusBadRequest, "sync not configured")
		return
	}
	s.syncMu.Lock()
	res, err := s.exporter.Export(s.store.List(), time.Now(), true)
	s.syncMu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "result": res})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ForceQUICReject *bool   `json:"force_quic_reject"`
		IPOnlyAction    *string `json:"ip_only_action"`
		UnmatchedAction *string `json:"unmatched_action"`
		STUNAction      *string `json:"stun_action"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	// Validate every supplied field before touching any state, so one bad value
	// leaves all four settings exactly as they were.
	ipOnly, okIPOnly := trimmedSetting(body.IPOnlyAction)
	if okIPOnly {
		if err := config.ValidateActionSetting("ip_only_action", ipOnly, s.cfg.Gate.Exits); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	unmatched, okUnmatched := trimmedSetting(body.UnmatchedAction)
	if okUnmatched {
		if err := config.ValidateActionSetting("unmatched_action", unmatched, s.cfg.Gate.Exits); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	stun, okSTUN := trimmedSetting(body.STUNAction)
	if okSTUN {
		if err := config.ValidateActionSetting("stun_action", stun, s.cfg.Gate.Exits); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()

	if body.ForceQUICReject != nil {
		s.gate.SetForceQUICReject(*body.ForceQUICReject)
		s.cfg.Gate.ForceQUICReject = *body.ForceQUICReject
	}
	if okIPOnly {
		s.gate.SetIPOnlyAction(ipOnly)
		s.cfg.Gate.IPOnlyAction = ipOnly
	}
	if okUnmatched {
		// Only new flows see the new policy: tracked connections keep their rule
		// and are never closed by a settings change.
		s.gate.SetUnmatchedAction(unmatched)
		s.cfg.Gate.UnmatchedAction = unmatched
	}
	if okSTUN {
		s.gate.SetSTUNAction(stun)
		s.cfg.Gate.STUNAction = stun
	}

	if s.runtimePath != "" {
		// Persist the complete document, not just the changed field, so a reload
		// restores exactly what this process is running.
		quic := s.gate.ForceQUICReject()
		curIPOnly := s.gate.IPOnlyAction()
		curUnmatched := s.gate.UnmatchedAction()
		curSTUN := s.gate.STUNAction()
		err := config.SaveRuntimeSettings(s.runtimePath, config.RuntimeSettings{
			ForceQUICReject: &quic,
			IPOnlyAction:    &curIPOnly,
			UnmatchedAction: &curUnmatched,
			STUNAction:      &curSTUN,
		})
		if err != nil {
			s.log.Error("save runtime settings", "path", s.runtimePath, "err", err)
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"force_quic_reject": s.gate.ForceQUICReject(),
		"ip_only_action":    s.gate.IPOnlyAction(),
		"unmatched_action":  s.gate.UnmatchedAction(),
		"stun_action":       s.gate.STUNAction(),
	})
}

// trimmedSetting reports the trimmed value of an optional action field and
// whether the client supplied it at all.
func trimmedSetting(v *string) (string, bool) {
	if v == nil {
		return "", false
	}
	return strings.TrimSpace(*v), true
}

// handleSandbox returns the full sandbox view (entries, LAN devices, IPv6 MACs).
func (s *Server) handleSandbox(w http.ResponseWriter, r *http.Request) {
	caller := callerIP(r)
	if s.sandbox == nil {
		writeJSON(w, http.StatusOK, sandbox.Snapshot{
			Enabled:      false,
			CallerIP:     caller,
			Entries:      []sandbox.Entry{},
			Devices:      []sandbox.Device{},
			ProtectedIPs: []string{},
		})
		return
	}
	snap, err := s.sandbox.Snapshot(r.Context(), caller)
	if err != nil {
		s.log.Warn("sandbox snapshot failed", "err", err)
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleSandboxAdd(w http.ResponseWriter, r *http.Request) {
	if s.sandboxDisabled(w) {
		return
	}
	var req struct {
		CIDR string `json:"cidr"`
		MAC  string `json:"mac"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	snap, err := s.sandbox.Add(r.Context(), req.CIDR, req.MAC, callerIP(r))
	s.writeSandboxResult(w, "add", snap, err)
}

func (s *Server) handleSandboxDelete(w http.ResponseWriter, r *http.Request) {
	if s.sandboxDisabled(w) {
		return
	}
	var req struct {
		CIDR string `json:"cidr"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	snap, err := s.sandbox.Delete(r.Context(), req.CIDR, callerIP(r))
	s.writeSandboxResult(w, "delete", snap, err)
}

func (s *Server) handleSandboxApply(w http.ResponseWriter, r *http.Request) {
	if s.sandboxDisabled(w) {
		return
	}
	snap, err := s.sandbox.Apply(r.Context(), callerIP(r))
	s.writeSandboxResult(w, "apply", snap, err)
}

// sandboxDisabled answers 400 and reports true when the feature is off.
func (s *Server) sandboxDisabled(w http.ResponseWriter) bool {
	if s.sandbox == nil {
		writeError(w, http.StatusBadRequest, "sandbox management is not enabled")
		return true
	}
	return false
}

// writeSandboxResult maps a mutation outcome: validation problems are the
// operator's (400, message shown verbatim); a failing script is a backend
// problem (502) and only logged in full.
func (s *Server) writeSandboxResult(w http.ResponseWriter, action string, snap sandbox.Snapshot, err error) {
	if err == nil {
		writeJSON(w, http.StatusOK, snap)
		return
	}
	if errors.Is(err, sandbox.ErrInvalid) {
		// Drop the sentinel prefix so the UI can show the reason directly.
		msg := strings.TrimPrefix(err.Error(), sandbox.ErrInvalid.Error()+": ")
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	s.log.Error("sandbox mutation failed", "action", action, "err", err)
	writeError(w, http.StatusBadGateway, err.Error())
}

// callerIP resolves the address of the device operating the page. Local Caddy
// terminates TLS and sets X-Forwarded-For, so that header wins; RemoteAddr is
// the fallback for direct access on 127.0.0.1:18080.
func callerIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		for _, part := range strings.Split(xff, ",") {
			if ip := normalizeHost(part); ip != "" {
				return ip
			}
		}
	}
	return normalizeHost(r.RemoteAddr)
}

// normalizeHost strips an optional port and IPv6 brackets and returns a
// canonical address, or "" when the text is not an IP at all.
func normalizeHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.Trim(s, "[]")
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String()
	}
	return ""
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		// Headers are already committed; nothing useful left to do.
		_ = err
	}
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

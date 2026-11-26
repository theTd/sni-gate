package rules

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"sni-gate/pkg/atomicfile"
	"sni-gate/pkg/sniff"
)

// Exporter renders rules as Mihomo rule-provider text files and rolls them out
// through the Mihomo REST API.
type Exporter struct {
	Dir          string
	API          string
	Secret       string
	Client       *http.Client
	KnownActions []string
}

// NewExporter builds an exporter. The secret file is required when api is set.
func NewExporter(dir, api, secretFile string, timeout time.Duration) (*Exporter, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("rules_dir must not be empty")
	}
	e := &Exporter{Dir: dir, API: strings.TrimRight(api, "/")}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	e.Client = &http.Client{Timeout: timeout}
	if e.API == "" {
		return e, nil
	}
	raw, err := os.ReadFile(secretFile)
	if err != nil {
		return nil, fmt.Errorf("read mihomo secret: %w", err)
	}
	e.Secret = strings.TrimSpace(string(raw))
	return e, nil
}

// SyncResult reports per-action line counts and provider verification.
type SyncResult struct {
	Files          map[string]int `json:"files"`
	Total          int            `json:"total"`
	Verified       bool           `json:"verified"`
	ProviderCounts map[string]int `json:"provider_counts,omitempty"`
}

// Export writes one file per action and, when an API is configured, pushes and
// verifies every provider. includeExpiring keeps TTL rules that are still live.
// ActionDeny rules are never written to exit-deny.txt (the file stays empty so
// Mihomo's global provider has 0 rules); exit-deny is enforced inline by
// sni-gate for sandboxed clients only.
func (e *Exporter) Export(list []Rule, now time.Time, includeExpiring bool) (SyncResult, error) {
	res := SyncResult{Files: map[string]int{}, ProviderCounts: map[string]int{}}
	actions := map[string]bool{}
	for _, a := range e.KnownActions {
		actions[a] = true
	}
	grouped := map[string][]Rule{}
	for _, r := range list {
		if r.Expired(now) {
			continue
		}
		if !includeExpiring && r.ExpiresAt > 0 {
			continue
		}
		if err := ValidateAction(r.Action); err != nil {
			return res, err
		}
		if r.Action == ActionDeny {
			// exit-deny is enforced inline by sni-gate for sandboxed clients
			// only; exporting it to Mihomo's global rule-provider would affect
			// non-sandbox LAN clients and break Mihomo's own DoH upstreams
			// under dns.respect-rules: true.
			continue
		}
		actions[r.Action] = true
		grouped[r.Action] = append(grouped[r.Action], r)
	}
	if err := os.MkdirAll(e.Dir, 0o755); err != nil {
		return res, fmt.Errorf("create rules dir: %w", err)
	}
	names := make([]string, 0, len(actions))
	for a := range actions {
		names = append(names, a)
	}
	sort.Strings(names)

	paths := make(map[string]string, len(names))
	for _, action := range names {
		path := filepath.Join(e.Dir, action+".txt")
		content := renderRules(grouped[action])
		if err := atomicfile.Write(path, content); err != nil {
			return res, fmt.Errorf("write %s: %w", action, err)
		}
		paths[action] = path
		res.Files[action] = len(grouped[action])
		res.Total += len(grouped[action])
	}
	if e.API == "" {
		return res, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), e.Client.Timeout)
	defer cancel()
	for _, action := range names {
		abs, err := filepath.Abs(paths[action])
		if err != nil {
			return res, fmt.Errorf("resolve %s: %w", paths[action], err)
		}
		payload, err := json.Marshal(map[string]string{"path": abs})
		if err != nil {
			return res, err
		}
		if err := e.do(ctx, http.MethodPut, "/providers/rules/"+url.PathEscape(action), payload, nil); err != nil {
			return res, fmt.Errorf("update provider %s: %w", action, err)
		}
	}
	var raw json.RawMessage
	if err := e.do(ctx, http.MethodGet, "/providers/rules", nil, &raw); err != nil {
		return res, fmt.Errorf("verify providers: %w", err)
	}
	providers, err := decodeProviderCounts(raw)
	if err != nil {
		return res, fmt.Errorf("verify providers: %w", err)
	}
	var mismatches []string
	for _, action := range names {
		count, ok := providers[action]
		if !ok {
			mismatches = append(mismatches, action+": missing")
			continue
		}
		res.ProviderCounts[action] = count
		if count != res.Files[action] {
			mismatches = append(mismatches, fmt.Sprintf("%s: want %d got %d", action, res.Files[action], count))
		}
	}
	if len(mismatches) > 0 {
		return res, fmt.Errorf("mihomo provider verification failed: %s", strings.Join(mismatches, "; "))
	}
	res.Verified = true
	return res, nil
}

// decodeProviderCounts turns a GET /providers/rules body into action ->
// ruleCount. Real Mihomo wraps the map in {"providers": {...}}; older test
// doubles (and any pre-wrapper controller) answer with the flat map, so both
// shapes are accepted. A provider literally named "providers" is told apart by
// its own "ruleCount" key.
func decodeProviderCounts(raw []byte) (map[string]int, error) {
	type stat struct {
		RuleCount int `json:"ruleCount"`
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, fmt.Errorf("decode providers: %w", err)
	}
	body := raw
	if wrapped, ok := top["providers"]; ok {
		var probe map[string]json.RawMessage
		if err := json.Unmarshal(wrapped, &probe); err == nil {
			if _, flat := probe["ruleCount"]; !flat {
				body = wrapped
			}
		}
	}
	var entries map[string]stat
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("decode providers: %w", err)
	}
	counts := make(map[string]int, len(entries))
	for name, s := range entries {
		counts[name] = s.RuleCount
	}
	return counts, nil
}

func (e *Exporter) do(ctx context.Context, method, path string, body []byte, out any) error {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, e.API+path, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if e.Secret != "" {
		req.Header.Set("Authorization", "Bearer "+e.Secret)
	}
	resp, err := e.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

// wildcardAsSuffix reports whether a glob pattern is exactly "*.<domain>",
// which is equivalent to DOMAIN-SUFFIX for every host it matches.
func wildcardAsSuffix(pattern string) (string, bool) {
	rest, ok := strings.CutPrefix(pattern, "*.")
	if !ok || rest == "" || strings.ContainsAny(rest, "*?") || !strings.Contains(rest, ".") {
		return "", false
	}
	if _, ok := sniff.NormalizeHostname(rest); !ok {
		return "", false
	}
	return rest, true
}

func renderRules(list []Rule) []byte {
	lines := make([]string, 0, len(list))
	for _, r := range list {
		switch r.MatchType {
		case MatchDomain:
			lines = append(lines, "DOMAIN,"+r.Pattern)
		case MatchDomainWildcard:
			// A pure "*.suffix" glob is exactly DOMAIN-SUFFIX in both Mihomo
			// routing and DNS rule-set matching, and keeps subdomain-of-subdomain
			// behaviour identical. Anything else needs the native wildcard type
			// (supported by Mihomo v1.19.31+).
			if suffix, ok := wildcardAsSuffix(r.Pattern); ok {
				lines = append(lines, "DOMAIN-SUFFIX,"+suffix)
			} else {
				lines = append(lines, "DOMAIN-WILDCARD,"+r.Pattern)
			}
		case MatchDomainSuffix:
			lines = append(lines, "DOMAIN-SUFFIX,"+r.Pattern)
		case MatchIPCIDR:
			lines = append(lines, "IP-CIDR,"+r.Pattern+",no-resolve")
		}
	}
	sort.Strings(lines)
	if len(lines) == 0 {
		return []byte{}
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

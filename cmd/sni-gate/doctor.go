package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sni-gate/pkg/config"
	"sni-gate/pkg/rules"
)

type checkResult struct {
	name   string
	ok     bool
	detail string
}

func runDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	configPath := fs.String("config", "/etc/sni-gate/config.yaml", "path to config file")
	live := fs.Bool("mihomo", false, "probe the Mihomo API")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	checks := []checkResult{
		{name: "配置文件", ok: true, detail: *configPath},
		{name: "配置校验", ok: true, detail: "invariants ok"},
	}
	if err := cfg.Validate(); err != nil {
		checks[1] = checkResult{name: "配置校验", ok: false, detail: err.Error()}
	} else {
		checks[1].detail = fmt.Sprintf("UI %s, exits %s", cfg.Listen, strings.Join(cfg.KnownExits(), ","))
	}
	checks = append(checks,
		ipOnlyActionCheck(cfg),
		writableCheck("状态目录", filepath.Dir(cfg.StatePath)),
		writableCheck("日志目录", filepath.Dir(cfg.JournalPath)),
		writableCheck("规则目录", cfg.RulesDir),
		stateCheck(cfg.StatePath),
		defaultDirectCheck(cfg.Gate.DefaultDirectFiles),
	)
	if *live {
		checks = append(checks, mihomoCheck(cfg))
	} else {
		checks = append(checks, checkResult{name: "Mihomo API", ok: true, detail: "跳过（--mihomo 可实测）"})
	}

	failed := 0
	for _, c := range checks {
		status := "OK  "
		if !c.ok {
			status = "FAIL"
			failed++
		}
		fmt.Printf("[%s] %-10s %s\n", status, c.name, c.detail)
	}
	if failed > 0 {
		return fmt.Errorf("%d 项检查失败", failed)
	}
	fmt.Println("全部检查通过")
	return nil
}

func writableCheck(name, dir string) checkResult {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return checkResult{name: name, ok: false, detail: err.Error()}
	}
	f, err := os.CreateTemp(dir, ".sni-gate-doctor-*")
	if err != nil {
		return checkResult{name: name, ok: false, detail: err.Error()}
	}
	tmp := f.Name()
	f.Close()
	os.Remove(tmp)
	return checkResult{name: name, ok: true, detail: dir + " 可写"}
}

func stateCheck(path string) checkResult {
	st := rules.NewStore(path)
	if err := st.Load(); err != nil {
		return checkResult{name: "规则状态", ok: false, detail: err.Error()}
	}
	return checkResult{name: "规则状态", ok: true, detail: fmt.Sprintf("%s，%d 条规则", path, st.Count())}
}

// defaultDirectCheck loads the configured dnsmasq/Mihomo domain lists. Missing
// files are tolerated (like stateCheck does for a missing state.json) so doctor
// stays usable off the router; unreadable or unparsable files fail.
func defaultDirectCheck(paths []string) checkResult {
	const name = "默认直连"
	if len(paths) == 0 {
		return checkResult{name: name, ok: true, detail: "未配置（关闭）"}
	}
	var existing, missing []string
	for _, p := range paths {
		if _, err := os.Stat(p); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				missing = append(missing, filepath.Base(p))
				continue
			}
			return checkResult{name: name, ok: false, detail: p + ": " + err.Error()}
		}
		existing = append(existing, p)
	}
	if len(existing) == 0 {
		return checkResult{
			name:   name,
			ok:     true,
			detail: fmt.Sprintf("%d 个文件均不存在，跳过加载（仅路由器上才有这些文件）", len(paths)),
		}
	}
	list, err := rules.LoadDefaultDirectFiles(existing)
	if err != nil {
		return checkResult{name: name, ok: false, detail: err.Error()}
	}
	detail := fmt.Sprintf("%d/%d 个文件，%d 个默认直连域名", len(existing), len(paths), list.Count())
	if len(missing) > 0 {
		detail += "；缺失: " + strings.Join(missing, ", ")
	}
	return checkResult{name: name, ok: true, detail: detail}
}

// ipOnlyActionCheck reports the policy applied to flows without any sniffeable
// host name. The value itself is validated by cfg.Validate; this surfaces it so
// an operator can see which behaviour a router install will get.
func ipOnlyActionCheck(cfg config.Config) checkResult {
	const name = "纯IP策略"
	if err := config.ValidateIPOnlyAction(cfg.Gate.IPOnlyAction, cfg.Gate.Exits); err != nil {
		return checkResult{name: name, ok: false, detail: err.Error()}
	}
	act := cfg.Gate.IPOnlyAction
	switch {
	case act == "":
		return checkResult{name: name, ok: true, detail: "严格白名单：入队并拒绝"}
	case strings.HasPrefix(act, "socks5://"):
		return checkResult{name: name, ok: true, detail: act + "（无 SNI 流量直接转入该 SOCKS5）"}
	default:
		return checkResult{name: name, ok: true, detail: act + "（无 SNI 流量直接按此策略转发）"}
	}
}

type providerInfo struct {
	RuleCount int `json:"ruleCount"`
}

func mihomoCheck(cfg config.Config) checkResult {
	if cfg.Mihomo.API == "" {
		return checkResult{name: "Mihomo API", ok: true, detail: "未配置"}
	}
	secret, err := os.ReadFile(cfg.Mihomo.SecretFile)
	if err != nil {
		return checkResult{name: "Mihomo API", ok: false, detail: "读取 secret: " + err.Error()}
	}
	client := &http.Client{Timeout: cfg.Mihomo.Timeout}
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(cfg.Mihomo.API, "/")+"/providers/rules", nil)
	if err != nil {
		return checkResult{name: "Mihomo API", ok: false, detail: err.Error()}
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(secret)))
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return checkResult{name: "Mihomo API", ok: false, detail: err.Error()}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return checkResult{name: "Mihomo API", ok: false, detail: fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))}
	}
	var providers map[string]providerInfo
	if err := json.Unmarshal(raw, &providers); err != nil {
		return checkResult{name: "Mihomo API", ok: false, detail: "解析响应: " + err.Error()}
	}
	return checkResult{
		name:   "Mihomo API",
		ok:     true,
		detail: fmt.Sprintf("%s，%d 个 provider，耗时 %s", cfg.Mihomo.API, len(providers), time.Since(start).Round(time.Millisecond)),
	}
}

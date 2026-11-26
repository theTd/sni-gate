package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"sni-gate/pkg/rules"
)

func runRules(args []string) error {
	if len(args) == 0 {
		return errors.New("rules requires a subcommand: ls, add, rm or sync")
	}
	sub := args[0]
	fs := flag.NewFlagSet("rules "+sub, flag.ContinueOnError)
	api := fs.String("api", "http://127.0.0.1:18080", "sni-gate API base URL")
	var matchType, pattern, action, proto, srcCIDR, note, id string
	var ttl int64
	var dstPort int
	switch sub {
	case "ls", "sync":
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
	case "add":
		fs.StringVar(&matchType, "match-type", "domain_suffix", "domain | domain_wildcard | domain_suffix | ip_cidr")
		fs.StringVar(&pattern, "pattern", "", "match pattern")
		fs.StringVar(&action, "action", "exit-default", "exit-deny | exit-direct | configured exit")
		fs.Int64Var(&ttl, "ttl", 0, "TTL in seconds (0 = permanent)")
		fs.IntVar(&dstPort, "dst-port", 0, "destination port constraint (0 = any)")
		fs.StringVar(&proto, "proto", "", "tcp | udp (empty = any)")
		fs.StringVar(&srcCIDR, "src-cidr", "", "source CIDR constraint")
		fs.StringVar(&note, "note", "", "free-form note")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
	case "rm":
		fs.StringVar(&id, "id", "", "rule id")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown rules subcommand %q", sub)
	}
	base := strings.TrimRight(*api, "/")
	switch sub {
	case "ls":
		body, err := ruleAPI(http.MethodGet, base+"/api/rules", "")
		if err != nil {
			return err
		}
		var resp struct {
			Rules []rules.Rule `json:"rules"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return err
		}
		if len(resp.Rules) == 0 {
			fmt.Println("没有生效规则")
			return nil
		}
		fmt.Printf("%-16s %-13s %-40s %-12s %-16s %s\n", "ID", "类型", "匹配内容", "动作", "过期", "备注")
		for _, r := range resp.Rules {
			exp := "永久"
			if r.ExpiresAt > 0 {
				exp = time.Unix(r.ExpiresAt, 0).Format("01-02 15:04")
			}
			fmt.Printf("%-16s %-13s %-40s %-12s %-16s %s\n", r.ID, r.MatchType, r.Pattern, r.Action, exp, r.Note)
		}
		return nil
	case "add":
		if pattern == "" {
			return errors.New("--pattern is required")
		}
		rule := rules.Rule{
			MatchType: rules.MatchType(matchType),
			Pattern:   pattern,
			Action:    action,
			DstPort:   dstPort,
			Proto:     proto,
			SrcCIDR:   srcCIDR,
			Note:      note,
		}
		if ttl > 0 {
			rule.ExpiresAt = time.Now().Add(time.Duration(ttl) * time.Second).Unix()
		}
		payload, err := json.Marshal(rule)
		if err != nil {
			return err
		}
		body, err := ruleAPI(http.MethodPost, base+"/api/rules", string(payload))
		if err != nil {
			return err
		}
		var added rules.Rule
		if err := json.Unmarshal(body, &added); err != nil {
			return err
		}
		fmt.Printf("已添加规则 %s: %s %s → %s\n", added.ID, added.MatchType, added.Pattern, added.Action)
		return nil
	case "rm":
		if id == "" {
			return errors.New("--id is required")
		}
		if _, err := ruleAPI(http.MethodDelete, base+"/api/rules/"+id, ""); err != nil {
			return err
		}
		fmt.Println("已撤销规则", id)
		return nil
	case "sync":
		body, err := ruleAPI(http.MethodPost, base+"/api/sync", "")
		if err != nil {
			return err
		}
		var res rules.SyncResult
		if err := json.Unmarshal(body, &res); err != nil {
			return err
		}
		fmt.Printf("规则文件已写入 %d 条\n", res.Total)
		keys := make([]string, 0, len(res.Files))
		for k := range res.Files {
			keys = append(keys, k)
		}
		for _, k := range keys {
			fmt.Printf("  %-16s %d 行\n", k, res.Files[k])
		}
		if res.Verified {
			fmt.Println("Mihomo provider 校验通过")
		} else {
			fmt.Println("Mihomo provider 未校验（未配置 API）")
		}
		return nil
	}
	return nil
}

func ruleAPI(method, url, body string) ([]byte, error) {
	var rd io.Reader
	if body != "" {
		rd = bytes.NewReader([]byte(body))
	}
	req, err := http.NewRequest(method, url, rd)
	if err != nil {
		return nil, err
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &e) == nil && e.Error != "" {
			return nil, errors.New(e.Error)
		}
		return nil, fmt.Errorf("%s %s: HTTP %d", method, url, res.StatusCode)
	}
	return raw, nil
}

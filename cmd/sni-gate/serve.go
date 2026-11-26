package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"sni-gate/pkg/config"
	"sni-gate/pkg/gate"
	"sni-gate/pkg/queue"
	"sni-gate/pkg/rules"
	"sni-gate/pkg/sandbox"
	"sni-gate/pkg/ui"
)

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	configPath := fs.String("config", "/etc/sni-gate/config.yaml", "path to config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	// The UI persists its toggles next to state.json. They win over config.yaml
	// so a restart never silently reverts an operator's last choice, but a stale
	// value (a removed exit, a hand-edited file) is ignored with a warning rather
	// than blocking startup.
	runtimePath := config.RuntimePath(cfg.StatePath)
	if rs, ok, err := config.LoadRuntimeSettings(runtimePath); err != nil {
		logger.Warn("runtime settings ignored", "path", runtimePath, "err", err)
	} else if ok {
		if rs.ForceQUICReject != nil {
			cfg.Gate.ForceQUICReject = *rs.ForceQUICReject
		}
		applyRuntimeAction := func(field string, dst *string, v *string) {
			if v == nil {
				return
			}
			val := strings.TrimSpace(*v)
			if err := config.ValidateActionSetting(field, val, cfg.Gate.Exits); err != nil {
				logger.Warn("runtime setting ignored", "field", field, "value", val, "err", err)
				return
			}
			*dst = val
		}
		applyRuntimeAction("ip_only_action", &cfg.Gate.IPOnlyAction, rs.IPOnlyAction)
		applyRuntimeAction("unmatched_action", &cfg.Gate.UnmatchedAction, rs.UnmatchedAction)
		applyRuntimeAction("stun_action", &cfg.Gate.STUNAction, rs.STUNAction)
		logger.Info("runtime settings loaded", "path", runtimePath)
	}

	for _, dir := range []string{
		filepath.Dir(cfg.StatePath),
		filepath.Dir(cfg.JournalPath),
		cfg.RulesDir,
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}

	store := rules.NewStore(cfg.StatePath)
	if err := store.Load(); err != nil {
		return err
	}
	q, err := queue.Open(cfg.JournalPath, cfg.Gate.QueueMax)
	if err != nil {
		return err
	}
	defer q.Close()

	exporter, err := rules.NewExporter(cfg.RulesDir, cfg.Mihomo.API, cfg.Mihomo.SecretFile, cfg.Mihomo.Timeout)
	if err != nil {
		logger.Warn("mihomo sync disabled", "err", err)
		exporter, err = rules.NewExporter(cfg.RulesDir, "", "", cfg.Mihomo.Timeout)
		if err != nil {
			return err
		}
	}
	exporter.KnownActions = cfg.KnownExits()

	var defaultDirect *rules.DefaultDirectList
	if paths := cfg.Gate.DefaultDirectFiles; len(paths) > 0 {
		defaultDirect, err = rules.LoadDefaultDirectFiles(paths)
		if err != nil {
			return err
		}
		logger.Info("default direct list loaded", "files", len(paths), "domains", defaultDirect.Count())
	}

	g := gate.New(gate.Options{
		TCPListen:       cfg.Gate.TCPListen,
		UDPListen:       cfg.Gate.UDPListen,
		PeekTimeout:     cfg.Gate.PeekTimeout,
		TCPPeekMax:      cfg.Gate.TCPPeekMax,
		UDPPeekMax:      cfg.Gate.UDPPeekMax,
		DirectMark:      cfg.Gate.DirectMark,
		ForceQUICReject: cfg.Gate.ForceQUICReject,
		IPOnlyAction:    cfg.Gate.IPOnlyAction,
		UnmatchedAction: cfg.Gate.UnmatchedAction,
		STUNAction:      cfg.Gate.STUNAction,
		Exits:           cfg.Gate.Exits,
		DialTimeout:     cfg.Mihomo.Timeout,
		DefaultDirect:   defaultDirect,
	}, store, q, logger)
	store.SetOnRevoke(func(r rules.Rule) {
		if n := g.Tracker().CloseByRule(r.ID); n > 0 {
			logger.Info("revoked rule closed live connections", "rule", r.ID, "count", n)
		}
	})
	store.StartReaper(30 * time.Second)
	defer store.StopReaper()

	api := ui.New(cfg, store, q, g, exporter, logger)
	api.SetRuntimePath(runtimePath)
	if cfg.Sandbox.Enabled {
		// The sandbox scope is driven entirely through sni-gate-fw.sh; without it
		// the UI tab stays read-only, so enabling is opt-in via config.yaml.
		sb := sandbox.New(cfg.Sandbox)
		api.SetSandbox(sb)
		logger.Info("sandbox scope enabled",
			"conf", cfg.Sandbox.ConfPath,
			"script", cfg.Sandbox.ScriptPath,
			"iface", cfg.Sandbox.Interface,
			"entries", sb.Count(),
		)
	}
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           api.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 2)
	go func() { errCh <- g.Serve(ctx) }()
	go func() {
		err := srv.ListenAndServe()
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errCh <- err
	}()
	logger.Info("sni-gate started",
		"ui", cfg.Listen,
		"tcp_gate", cfg.Gate.TCPListen,
		"udp_gate", cfg.Gate.UDPListen,
		"exits", cfg.KnownExits(),
		"ip_only_action", cfg.Gate.IPOnlyAction,
		"unmatched_action", cfg.Gate.UnmatchedAction,
		"stun_action", cfg.Gate.STUNAction,
	)
	select {
	case <-ctx.Done():
		logger.Info("shutdown requested")
	case err := <-errCh:
		if err != nil {
			stop()
			shutdown(srv, logger)
			return err
		}
	}
	shutdown(srv, logger)
	return nil
}

func shutdown(srv *http.Server, logger *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		logger.Warn("http shutdown", "err", err)
	}
}

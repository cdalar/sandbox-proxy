// Command sandbox-proxy runs the egress proxy described in README.md.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cdalar/sandbox-proxy/internal/ca"
	"github.com/cdalar/sandbox-proxy/internal/config"
	"github.com/cdalar/sandbox-proxy/internal/proxy"
)

func main() {
	path := flag.String("config", "config.yaml", "configuration file")
	flag.Parse()
	if err := run(*path); err != nil {
		fmt.Fprintln(os.Stderr, "sandbox-proxy:", err)
		os.Exit(1)
	}
}

func run(path string) error {
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	var audit io.Writer = os.Stderr
	if cfg.AuditLog != "" {
		f, err := os.OpenFile(cfg.AuditLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		audit = f
	}
	var root *ca.CA
	if cfg.CA.Cert != "" || cfg.CA.Key != "" {
		if root, err = ca.LoadOrCreate(cfg.CA.Cert, cfg.CA.Key); err != nil {
			return fmt.Errorf("ca: %w", err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	sbs, errs := cfg.AllSandboxes()
	for _, err := range errs {
		logger.Warn("sandbox skipped", "err", err)
	}
	p := proxy.New(sbs, root, slog.New(slog.NewJSONHandler(audit, nil)))
	if cfg.UpstreamCA != "" {
		pem, err := os.ReadFile(cfg.UpstreamCA)
		if err == nil {
			err = p.TrustUpstream(pem)
		}
		if err != nil {
			return fmt.Errorf("upstream_ca: %w", err)
		}
	}
	if cfg.SandboxesDir != "" {
		go cfg.WatchSandboxes(ctx, time.Second, func(sbs []config.Sandbox) {
			p.SetSandboxes(sbs)
			logger.Info("sandboxes loaded", "count", len(sbs))
		}, func(err error) { logger.Warn("sandbox skipped", "err", err) })
	}

	srv := &http.Server{Addr: cfg.Listen, Handler: p, ReadHeaderTimeout: 30 * time.Second}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	logger.Info("listening", "addr", cfg.Listen, "sandboxes", len(sbs))
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

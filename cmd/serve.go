package cmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"go-whois-server/internal/cache"
	"go-whois-server/internal/iprange"
	rdappkg "go-whois-server/internal/rdap"
	"go-whois-server/internal/server"
	whoispkg "go-whois-server/internal/whois"
)

func Start() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "fatal: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	addr := flag.String("addr", envOr("WHOIS_ADDR", ":8080"), "HTTP listen address")
	timeout := flag.Duration("timeout", envDuration("WHOIS_TIMEOUT", 10*time.Second), "upstream WHOIS timeout")
	cacheTTL := flag.Duration("cache-ttl", envDuration("WHOIS_CACHE_TTL", 15*time.Minute), "TTL for cached WHOIS responses")
	allowSpec := flag.String("allow", envOr("WHOIS_ALLOW", ""), "comma-separated allow-list of IPs or CIDRs for /whois (empty = no restriction)")
	disableCache := flag.Bool("disable-cache", false, "disable the in-memory cache")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	whoisClient := whoispkg.New(*timeout)
	rdapClient := rdappkg.New(*timeout)
	var resultCache *cache.Cache[string, *server.CachedResult]
	if !*disableCache {
		resultCache = cache.New[string, *server.CachedResult](*cacheTTL)
		defer resultCache.Stop()
		logger.Info("cache enabled", "ttl", cacheTTL.String())
	} else {
		logger.Info("cache disabled")
	}

	svc := server.NewLookupService(whoisClient, rdapClient, resultCache, logger)

	var allow *iprange.Set
	if *allowSpec != "" {
		var err error
		allow, err = iprange.Parse(*allowSpec)
		if err != nil {
			return fmt.Errorf("invalid -allow: %w", err)
		}
		logger.Info("allow-list enabled", "entries", allow.Size())
	}

	handlers := &server.Handlers{Service: svc, Logger: logger, Allow: allow}

	mux := http.NewServeMux()
	handlers.Routes(mux)

	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	// Graceful shutdown on SIGINT / SIGTERM.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("listening", "addr", *addr)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		logger.Info("shutdown signal received; draining")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	logger.Info("server stopped cleanly")
	return nil
}

func envOr(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

func envDuration(key string, def time.Duration) time.Duration {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
		fmt.Fprintf(os.Stderr, "warning: invalid %s=%q, falling back to %s\n", key, v, def)
	}
	return def
}
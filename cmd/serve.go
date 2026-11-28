package cmd

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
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
	loadDotEnv(".env")

	addr := flag.String("addr", envOr("WHOIS_ADDR", ":8080"), "HTTP listen address")
	timeout := flag.Duration("timeout", envDuration("WHOIS_TIMEOUT", 10*time.Second), "upstream WHOIS timeout")
	cacheTTL := flag.Duration("cache-ttl", envDuration("WHOIS_CACHE_TTL", 15*time.Minute), "TTL for cached WHOIS responses")
	reloadMinInterval := flag.Duration("reload-min-interval", envDuration("WHOIS_RELOAD_MIN_INTERVAL", 30*time.Minute), "minimum interval between forced reloads per domain")
	allowSpec := flag.String("allow", envOr("WHOIS_ALLOW", ""), "comma-separated allow-list of IPs or CIDRs for /whois (empty = no restriction)")
	cacheMax := flag.Int("cache-max-entries", envInt("WHOIS_CACHE_MAX_ENTRIES", 10000), "maximum cached results (0 = unbounded)")
	rateLimit := flag.Int("rate-limit", envInt("WHOIS_RATE_LIMIT", 0), "per-client requests per minute for lookup/reload routes (0 = off; behind a proxy all clients share its IP)")
	rateBurst := flag.Int("rate-burst", envInt("WHOIS_RATE_BURST", 10), "per-client burst size for -rate-limit")
	trustedSpec := flag.String("trusted-proxies", envOr("WHOIS_TRUSTED_PROXIES", ""), "comma-separated IPs/CIDRs of reverse proxies whose X-Forwarded-For is trusted (empty = ignore XFF)")
	disableCache := flag.Bool("disable-cache", false, "disable the in-memory cache")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	whoisClient := whoispkg.New(*timeout)
	rdapClient := rdappkg.New(*timeout)
	var resultCache *cache.Cache[string, *server.CachedResult]
	if !*disableCache {
		resultCache = cache.New[string, *server.CachedResult](*cacheTTL)
		resultCache.SetMaxEntries(*cacheMax)
		defer resultCache.Stop()
		logger.Info("cache enabled", "ttl", cacheTTL.String(), "max_entries", *cacheMax)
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

	var trusted *iprange.Set
	if *trustedSpec != "" {
		var err error
		trusted, err = iprange.Parse(*trustedSpec)
		if err != nil {
			return fmt.Errorf("invalid -trusted-proxies: %w", err)
		}
		logger.Info("trusted proxies configured", "entries", trusted.Size())
	}

	handlers := &server.Handlers{
		TrustedProxies:     trusted,
		Service:            svc,
		Logger:             logger,
		Allow:              allow,
		ReloadMinInterval:  *reloadMinInterval,
		RateLimitPerMinute: *rateLimit,
		RateLimitBurst:     *rateBurst,
	}
	if *rateLimit > 0 {
		logger.Info("rate limit enabled", "per_minute", *rateLimit, "burst", *rateBurst)
	}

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

func envInt(key string, def int) int {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
		fmt.Fprintf(os.Stderr, "warning: invalid %s=%q, falling back to %d\n", key, v, def)
	}
	return def
}

// loadDotEnv loads KEY=VALUE pairs from path into process environment.
// Existing environment variables are not overridden.
func loadDotEnv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	s := bufio.NewScanner(f)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 {
			if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
				v = v[1 : len(v)-1]
			}
		}
		if _, exists := os.LookupEnv(k); exists {
			continue
		}
		_ = os.Setenv(k, v)
	}
}

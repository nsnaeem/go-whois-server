// Package cache provides a small in-memory TTL cache.
//
// It is intentionally generic and dependency-free so it can be reused
// for anything that benefits from short-lived memoization.
package cache

import (
	"context"
	"sync"
	"time"
)

type entry[V any] struct {
	value     V
	expiresAt time.Time
}

// Cache is a thread-safe in-memory cache with per-entry TTL.
//
// The zero value is not usable; construct one with New.
type Cache[K comparable, V any] struct {
	mu   sync.RWMutex
	m    map[K]entry[V]
	ttl  time.Duration
	now  func() time.Time // injectable for tests
	stop chan struct{}
}

// New returns a Cache with the given TTL.
//
// A background goroutine sweeps expired entries at half the TTL
// interval. Call Stop to release it.
func New[K comparable, V any](ttl time.Duration) *Cache[K, V] {
	if ttl <= 0 {
		ttl = time.Minute
	}
	c := &Cache[K, V]{
		m:    make(map[K]entry[V]),
		ttl:  ttl,
		now:  time.Now,
		stop: make(chan struct{}),
	}
	go c.sweepLoop()
	return c
}

// Stop releases the background sweep goroutine. Safe to call multiple times.
func (c *Cache[K, V]) Stop() {
	select {
	case <-c.stop:
		// already closed
	default:
		close(c.stop)
	}
}

func (c *Cache[K, V]) sweepLoop() {
	interval := c.ttl / 2
	if interval < time.Second {
		interval = time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case now := <-t.C:
			c.sweep(now)
		}
	}
}

func (c *Cache[K, V]) sweep(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, e := range c.m {
		if !now.Before(e.expiresAt) {
			delete(c.m, k)
		}
	}
}

// Get returns the value for key, or the zero value and false if missing
// or expired. An expired entry is also deleted lazily.
func (c *Cache[K, V]) Get(key K) (V, bool) {
	c.mu.RLock()
	e, ok := c.m[key]
	c.mu.RUnlock()
	if !ok {
		var zero V
		return zero, false
	}
	if c.now().After(e.expiresAt) {
		c.mu.Lock()
		delete(c.m, key)
		c.mu.Unlock()
		var zero V
		return zero, false
	}
	return e.value, true
}

// Set stores value for key with the cache's TTL.
func (c *Cache[K, V]) Set(key K, value V) {
	c.mu.Lock()
	c.m[key] = entry[V]{value: value, expiresAt: c.now().Add(c.ttl)}
	c.mu.Unlock()
}

// Delete removes key from the cache.
func (c *Cache[K, V]) Delete(key K) {
	c.mu.Lock()
	delete(c.m, key)
	c.mu.Unlock()
}

// Len returns the current number of entries (including possibly expired).
// Useful for metrics/tests.
func (c *Cache[K, V]) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.m)
}

// GetOrCompute returns the cached value for key if present and fresh.
// Otherwise it calls fn, stores the result, and returns it.
//
// The bool reports whether the value came from the cache.
//
// If ctx is canceled before fn completes, the cached value will not be stored.
func (c *Cache[K, V]) GetOrCompute(
	ctx context.Context,
	key K,
	fn func(ctx context.Context) (V, error),
) (V, bool, error) {
	if v, ok := c.Get(key); ok {
		return v, true, nil
	}

	v, err := fn(ctx)
	if err != nil {
		var zero V
		return zero, false, err
	}
	if ctx.Err() != nil {
		var zero V
		return zero, false, ctx.Err()
	}
	c.Set(key, v)
	return v, false, nil
}

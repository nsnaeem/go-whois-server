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
	max  int // 0 = unbounded

	flightMu sync.Mutex
	inflight map[K]*call[V]
}

// SetMaxEntries caps the number of entries. When the cache is full,
// inserting a new key evicts one arbitrary entry. n <= 0 removes the cap.
func (c *Cache[K, V]) SetMaxEntries(n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if n < 0 {
		n = 0
	}
	c.max = n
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
	if c.max > 0 {
		if _, exists := c.m[key]; !exists {
			for len(c.m) >= c.max {
				for k := range c.m { // map order is unspecified: arbitrary victim
					delete(c.m, k)
					break
				}
			}
		}
	}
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
// Concurrent misses for the same key share a single fn call. If that
// call's caller is canceled, waiting callers whose own context is still
// live retry instead of inheriting the cancellation.
//
// The bool reports whether the value came from the cache.
//
// If ctx is canceled before fn completes, the cached value will not be stored.
func (c *Cache[K, V]) GetOrCompute(
	ctx context.Context,
	key K,
	fn func(ctx context.Context) (V, error),
) (V, bool, error) {
	var zero V
	for {
		if v, ok := c.Get(key); ok {
			return v, true, nil
		}

		c.flightMu.Lock()
		if cl, ok := c.inflight[key]; ok {
			c.flightMu.Unlock()
			select {
			case <-cl.done:
			case <-ctx.Done():
				return zero, false, ctx.Err()
			}
			if cl.leaderCanceled && ctx.Err() == nil {
				continue // the leader's client went away; try again ourselves
			}
			if cl.err != nil {
				return zero, false, cl.err
			}
			return cl.val, false, nil
		}
		cl := &call[V]{done: make(chan struct{})}
		if c.inflight == nil {
			c.inflight = make(map[K]*call[V])
		}
		c.inflight[key] = cl
		c.flightMu.Unlock()

		c.lead(ctx, key, cl, fn)
		if cl.err != nil {
			return zero, false, cl.err
		}
		return cl.val, false, nil
	}
}

type call[V any] struct {
	done           chan struct{}
	val            V
	err            error
	leaderCanceled bool
}

func (c *Cache[K, V]) lead(ctx context.Context, key K, cl *call[V], fn func(ctx context.Context) (V, error)) {
	defer func() {
		c.flightMu.Lock()
		delete(c.inflight, key)
		c.flightMu.Unlock()
		close(cl.done)
	}()
	cl.leaderCanceled = true // until fn returns normally (covers panics)
	v, err := fn(ctx)
	cl.leaderCanceled = ctx.Err() != nil
	if cl.leaderCanceled {
		cl.err = ctx.Err()
		return
	}
	if err != nil {
		cl.err = err
		return
	}
	c.Set(key, v)
	cl.val = v
}

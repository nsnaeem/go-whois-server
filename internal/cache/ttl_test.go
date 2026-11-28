package cache

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNew_DefaultTTL(t *testing.T) {
	c := New[string, int](0)
	defer c.Stop()
	if c.ttl <= 0 {
		t.Fatalf("expected positive default TTL, got %v", c.ttl)
	}
}

func TestGetSet(t *testing.T) {
	c := New[string, int](time.Minute)
	defer c.Stop()

	if _, ok := c.Get("missing"); ok {
		t.Fatal("expected miss for unknown key")
	}

	c.Set("k", 42)
	v, ok := c.Get("k")
	if !ok || v != 42 {
		t.Fatalf("Get = (%v, %v), want (42, true)", v, ok)
	}
}

func TestExpiration(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	c := New[string, int](time.Minute)
	defer c.Stop()
	c.now = func() time.Time { return now }

	c.Set("k", 1)

	// Within TTL — still present.
	now = now.Add(30 * time.Second)
	if _, ok := c.Get("k"); !ok {
		t.Fatal("expected hit within TTL")
	}

	// Past TTL — miss.
	now = now.Add(31 * time.Second)
	if _, ok := c.Get("k"); ok {
		t.Fatal("expected miss after TTL")
	}
}

func TestDelete(t *testing.T) {
	c := New[string, int](time.Minute)
	defer c.Stop()
	c.Set("k", 1)
	c.Delete("k")
	if _, ok := c.Get("k"); ok {
		t.Fatal("expected miss after delete")
	}
}

func TestSweepLoop(t *testing.T) {
	// Use a tiny TTL so the sweep loop is fast.
	c := New[string, int](50 * time.Millisecond)
	defer c.Stop()

	c.Set("a", 1)
	c.Set("b", 2)
	if c.Len() != 2 {
		t.Fatalf("Len = %d, want 2", c.Len())
	}

	// Wait long enough for entries to expire and the sweep to fire.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c.Len() == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("sweep did not clear entries; Len = %d", c.Len())
}

func TestGetOrCompute_CachesResult(t *testing.T) {
	c := New[string, int](time.Minute)
	defer c.Stop()

	var calls atomic.Int32
	fn := func(_ context.Context) (int, error) {
		calls.Add(1)
		return 7, nil
	}

	v, cached, err := c.GetOrCompute(context.Background(), "k", fn)
	if err != nil || v != 7 || cached {
		t.Fatalf("first call = (%d, %v, %v), want (7, false, nil)", v, cached, err)
	}

	v, cached, err = c.GetOrCompute(context.Background(), "k", fn)
	if err != nil || v != 7 || !cached {
		t.Fatalf("second call = (%d, %v, %v), want (7, true, nil)", v, cached, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("fn called %d times, want 1", calls.Load())
	}
}

func TestGetOrCompute_PropagatesError(t *testing.T) {
	c := New[string, int](time.Minute)
	defer c.Stop()

	want := errors.New("boom")
	_, _, err := c.GetOrCompute(context.Background(), "k", func(_ context.Context) (int, error) {
		return 0, want
	})
	if !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v", err, want)
	}
	if _, ok := c.Get("k"); ok {
		t.Fatal("expected nothing to be cached after error")
	}
}

func TestGetOrCompute_DoesNotStoreOnCanceledContext(t *testing.T) {
	c := New[string, int](time.Minute)
	defer c.Stop()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, _, err := c.GetOrCompute(ctx, "k", func(_ context.Context) (int, error) {
		return 5, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if _, ok := c.Get("k"); ok {
		t.Fatal("expected nothing cached when ctx was already canceled")
	}
}

func TestConcurrent(t *testing.T) {
	c := New[int, int](time.Minute)
	defer c.Stop()

	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				c.Set(i, j)
				_, _ = c.Get(i)
			}
		}(i)
	}
	wg.Wait()
}
func TestMaxEntries_Bounded(t *testing.T) {
	c := New[int, int](time.Minute)
	defer c.Stop()
	c.SetMaxEntries(3)
	for i := 0; i < 100; i++ {
		c.Set(i, i)
	}
	if got := c.Len(); got != 3 {
		t.Fatalf("Len() = %d, want 3", got)
	}
	if v, ok := c.Get(99); !ok || v != 99 {
		t.Errorf("Get(99) = %d, %v; want the most recent insert to be present", v, ok)
	}
}

func TestMaxEntries_OverwriteDoesNotEvict(t *testing.T) {
	c := New[string, int](time.Minute)
	defer c.Stop()
	c.SetMaxEntries(2)
	c.Set("a", 1)
	c.Set("b", 2)
	c.Set("a", 3)
	if _, ok := c.Get("b"); !ok {
		t.Error("overwriting an existing key evicted another entry")
	}
	if v, _ := c.Get("a"); v != 3 {
		t.Errorf("Get(a) = %d, want 3", v)
	}
}

func TestGetOrCompute_CollapsesConcurrentMisses(t *testing.T) {
	c := New[string, int](time.Minute)
	defer c.Stop()

	var calls atomic.Int32
	release := make(chan struct{})
	fn := func(context.Context) (int, error) {
		calls.Add(1)
		<-release
		return 42, nil
	}

	const n = 10
	var started, done sync.WaitGroup
	results := make([]int, n)
	for i := 0; i < n; i++ {
		started.Add(1)
		done.Add(1)
		go func(i int) {
			defer done.Done()
			started.Done()
			v, _, err := c.GetOrCompute(context.Background(), "k", fn)
			if err != nil {
				t.Error(err)
			}
			results[i] = v
		}(i)
	}
	started.Wait()
	time.Sleep(20 * time.Millisecond) // let followers queue behind the leader
	close(release)
	done.Wait()

	if got := calls.Load(); got != 1 {
		t.Errorf("fn called %d times, want 1", got)
	}
	for i, v := range results {
		if v != 42 {
			t.Errorf("results[%d] = %d, want 42", i, v)
		}
	}
}

func TestGetOrCompute_FollowerSurvivesCanceledLeader(t *testing.T) {
	c := New[string, int](time.Minute)
	defer c.Stop()

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderIn := make(chan struct{})
	go func() {
		_, _, _ = c.GetOrCompute(leaderCtx, "k", func(ctx context.Context) (int, error) {
			close(leaderIn)
			<-ctx.Done()
			return 0, ctx.Err()
		})
	}()
	<-leaderIn

	resCh := make(chan int, 1)
	go func() {
		v, _, err := c.GetOrCompute(context.Background(), "k", func(context.Context) (int, error) {
			return 7, nil
		})
		if err != nil {
			t.Error(err)
		}
		resCh <- v
	}()
	time.Sleep(20 * time.Millisecond)
	cancelLeader()

	select {
	case v := <-resCh:
		if v != 7 {
			t.Errorf("follower got %d, want 7", v)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("follower did not finish")
	}
}

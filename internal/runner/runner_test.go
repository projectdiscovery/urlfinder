package runner

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"testing/iotest"
	"time"
)

func TestEnumerateMultipleUrlsWithCtxReturnsReaderError(t *testing.T) {
	readErr := errors.New("input read failed")
	runner := &Runner{}

	err := runner.EnumerateMultipleUrlsWithCtx(context.Background(), iotest.ErrReader(readErr), nil)
	if !errors.Is(err, readErr) {
		t.Fatalf("EnumerateMultipleUrlsWithCtx returned %v, want %v", err, readErr)
	}
}

func TestNewRunnerPreservesRateLimitDuration(t *testing.T) {
	opts := &Options{
		ProviderConfig: filepath.Join(t.TempDir(), "provider-config.yaml"),
	}
	if err := opts.RateLimits.Set("waybackarchive=15/m"); err != nil {
		t.Fatal(err)
	}
	if err := opts.RateLimits.Set("alienvault=10/s"); err != nil {
		t.Fatal(err)
	}

	r, err := NewRunner(opts)
	if err != nil {
		t.Fatal(err)
	}

	gotCount, ok := r.rateLimit.Custom.Get("waybackarchive")
	if !ok || gotCount != 15 {
		t.Fatalf("waybackarchive count = (%d, %v), want (15, true)", gotCount, ok)
	}
	gotDur, ok := r.rateLimit.CustomDuration.Get("waybackarchive")
	if !ok || gotDur != time.Minute {
		t.Fatalf("waybackarchive duration = (%v, %v), want (1m0s, true)", gotDur, ok)
	}

	gotCount, ok = r.rateLimit.Custom.Get("alienvault")
	if !ok || gotCount != 10 {
		t.Fatalf("alienvault count = (%d, %v), want (10, true)", gotCount, ok)
	}
	gotDur, ok = r.rateLimit.CustomDuration.Get("alienvault")
	if !ok || gotDur != time.Second {
		t.Fatalf("alienvault duration = (%v, %v), want (1s, true)", gotDur, ok)
	}
}

func TestDefaultRateLimitsKeepWaybackSpeed(t *testing.T) {
	opts := &Options{
		ProviderConfig: filepath.Join(t.TempDir(), "provider-config.yaml"),
	}
	for _, v := range defaultRateLimits {
		if err := opts.RateLimits.Set(v); err != nil {
			t.Fatal(err)
		}
	}

	r, err := NewRunner(opts)
	if err != nil {
		t.Fatal(err)
	}

	gotCount, ok := r.rateLimit.Custom.Get("waybackarchive")
	if !ok || gotCount != 15 {
		t.Fatalf("waybackarchive count = (%d, %v), want (15, true)", gotCount, ok)
	}
	gotDur, ok := r.rateLimit.CustomDuration.Get("waybackarchive")
	if !ok || gotDur != time.Second {
		t.Fatalf("waybackarchive duration = (%v, %v), want (1s, true)", gotDur, ok)
	}
}

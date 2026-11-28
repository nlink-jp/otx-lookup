package engine

import (
	"context"
	"errors"
	"testing"
)

// A cancellation that lands at the second type asked is not a failed type: it
// stops the lookup, and no incomplete answer is built (server-migration §5).
// The stub ignores ctx, so the ctx is cancelled before the call: the first
// type answers, the second fails as a cancelled request does.
func TestACancellationAtTheSecondTypeStopsTheLookup(t *testing.T) {
	s := &stub{
		generals: map[string]string{"domain/example.com": general(0)},
		errs:     map[string]error{"hostname/example.com": context.Canceled},
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := newEngine(t, s).Lookup(ctx, "example.com", Options{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Lookup = %+v, %v; want context.Canceled", res, err)
	}
}

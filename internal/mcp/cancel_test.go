package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/nlink-jp/mcp/client"
	"github.com/nlink-jp/otx-lookup/internal/engine"
)

// waitingEngine's Lookup waits for its ctx.
type waitingEngine struct {
	stubEngine
	cancelled chan error
}

func (w *waitingEngine) Lookup(ctx context.Context, _ string, _ engine.Options) (*engine.Result, error) {
	return nil, wait(ctx, w.cancelled)
}

// The engine's ctx ends when the call is cancelled (notifications/cancelled):
// the upstream request is not left running after the caller has gone.
func TestACancelledCallCancelsTheEngine(t *testing.T) {
	w := &waitingEngine{cancelled: make(chan error, 1)}
	s, _ := newServer(t, &stubEngine{})
	s.New = func(bool) Engine { return w }
	cl := openWith(t, func(ctx context.Context, in io.Reader, out io.Writer) error {
		return s.Serve(ctx, in, out)
	}, client.Options{CancelNotice: true})
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if _, err := cl.CallTool(ctx, ToolLookupIndicator, json.RawMessage(`{"indicator":"8.8.8.8"}`), nil); err == nil {
		t.Fatal("the cancelled call returned a result")
	}
	select {
	case err := <-w.cancelled:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("the engine's ctx ended with %v, want context.Canceled", err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("the engine never returned")
	}
}

// wait blocks until ctx ends, or a while, and reports which.
func wait(ctx context.Context, cancelled chan<- error) error {
	select {
	case <-ctx.Done():
		cancelled <- ctx.Err()
		return ctx.Err()
	case <-time.After(5 * time.Second):
		cancelled <- nil
		return errors.New("not cancelled")
	}
}

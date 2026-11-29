package engine

import (
	"context"
	"errors"
	"testing"

	"github.com/nlink-jp/otx-lookup/internal/indicator"
)

// The engine names the argument it refused, with the check's own message,
// before anything is sent: a caller that names arguments need not run the
// checks again.
func TestArgumentRefusalsSayWhichArgument(t *testing.T) {
	s := &stub{}
	e := newEngine(t, s)
	_, want := indicator.Classify("not a target")
	_, err := e.Lookup(context.Background(), "not a target", Options{})
	var ae *ArgError
	if want == nil || !errors.As(err, &ae) || ae.Arg != "indicator" || err.Error() != want.Error() {
		t.Errorf("a bad indicator: %v (%#v), want an ArgError about indicator: %v", err, ae, want)
	}
	_, err = e.Lookup(context.Background(), "8.8.8.8", Options{Sections: []string{"no_such_section"}})
	if !errors.As(err, &ae) || ae.Arg != "sections" {
		t.Errorf("a bad section: %v, want an ArgError about sections", err)
	}
	_, err = e.Pulse(context.Background(), "", PulseOptions{})
	if !errors.As(err, &ae) || ae.Arg != "pulse_id" || err.Error() != "empty pulse id" {
		t.Errorf("an empty pulse id: %v, want an ArgError about pulse_id", err)
	}
	if len(s.calls) != 0 {
		t.Errorf("%d requests before a refusal", len(s.calls))
	}
}

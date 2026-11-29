package engine

// ArgError is the engine refusing one of a call's arguments before anything
// is sent. Arg names it — "indicator", "sections" or "pulse_id" — so a caller
// that names arguments (the MCP tools) need not run the checks again. The
// message is the check's own, and the error unwraps to it.
type ArgError struct {
	Arg string
	Err error
}

func (e *ArgError) Error() string { return e.Err.Error() }
func (e *ArgError) Unwrap() error { return e.Err }

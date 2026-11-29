package mcp

import (
	"context"
	"io"
	"log/slog"
	"os"

	"github.com/nlink-jp/mcptool"

	"github.com/nlink-jp/otx-lookup/internal/cache"
	"github.com/nlink-jp/otx-lookup/internal/config"
	"github.com/nlink-jp/otx-lookup/internal/engine"
)

// serverName is the name the server reports when a client opens it, and what
// a client lists the server as.
const serverName = "otx-lookup"

// Engine is the subset of the shared core the tools need. Both faces go through
// the same engine, so an agent and a human cannot get different answers.
type Engine interface {
	Lookup(ctx context.Context, target string, opts engine.Options) (*engine.Result, error)
	Pulse(ctx context.Context, id string, opts engine.PulseOptions) (*engine.PulseResult, error)
	Search(ctx context.Context, query string, page, limit int) (*engine.SearchResult, error)
}

// EngineFactory builds an engine for one call. It takes the anonymous flag
// because a per-call `anonymous: true` has to drop the configured key, and the
// key is baked into the client at construction.
type EngineFactory func(anonymous bool) Engine

// Server holds the tools' dependencies. Build makes the MCP server over it.
// The protocol — both eras, framing, versions, cancellation — is
// nlink-jp/mcp's (organization ADR-030, ADR-0001); the tool conventions —
// argument decoding, structured errors, results, serving — are
// nlink-jp/mcptool's (organization ADR-031, ADR-0002).
type Server struct {
	Cfg     *config.Config
	Cache   *cache.Store
	Version string
	New     EngineFactory
	// Log receives the protocol layer's diagnostics (Warn and above); nil
	// means os.Stderr. stdout belongs to the JSON-RPC stream.
	Log io.Writer
}

// Build returns the MCP server, its tools registered in toolDefinitions'
// order. Serve it with mcptool/serve's Run. Diagnostics (Warn and above) go
// to s.Log, or to os.Stderr: stdout belongs to the JSON-RPC stream.
func (s *Server) Build() (*mcptool.Server, error) {
	ms, err := mcptool.New(mcptool.Info{Name: serverName, Version: s.Version, Instructions: instructions}, mcptool.Options{
		Logger: slog.New(slog.NewTextHandler(s.logTo(), &slog.HandlerOptions{Level: slog.LevelWarn})),
	})
	if err != nil {
		return nil, err
	}
	if err := s.register(ms); err != nil {
		return nil, err
	}
	return ms, nil
}

// logTo is where the protocol layer's diagnostics go.
func (s *Server) logTo() io.Writer {
	if s.Log != nil {
		return s.Log
	}
	return os.Stderr
}

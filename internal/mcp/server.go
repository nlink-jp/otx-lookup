package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/nlink-jp/mcp"
	mcpserver "github.com/nlink-jp/mcp/server"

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

// Server serves the engine as MCP tools over stdio. The protocol — both eras,
// framing, versions, cancellation — is nlink-jp/mcp's (organization ADR-030);
// this type holds the tools.
type Server struct {
	Cfg     *config.Config
	Cache   *cache.Store
	Version string
	New     EngineFactory
}

// Serve runs the server until stdin reaches EOF (answering every request that
// arrived), ctx is cancelled, or a write to stdout fails.
func (s *Server) Serve(ctx context.Context, stdin io.Reader, stdout io.Writer) error {
	if stdin == nil {
		return fmt.Errorf("no input stream: the MCP server reads JSON-RPC from stdin")
	}
	ts, err := s.toolServer()
	if err != nil {
		return err
	}
	return ts.Serve(ctx, stdin, stdout)
}

// toolServer registers toolDefinitions, in order, on a fresh protocol server;
// each handler calls callTool. One is built per Serve.
func (s *Server) toolServer() (*mcpserver.ToolServer, error) {
	ts, err := mcpserver.New(mcpserver.Info{
		Server:       mcp.Implementation{Name: serverName, Version: s.Version},
		Instructions: instructions,
	}, mcpserver.Options{
		// One call at a time, as before the module: the engine's cache and its request pacing assume it.
		Workers: 1,
		// Calls sent side by side wait, as they did before the module: the
		// default of 16 would refuse the 17th as "server busy".
		QueueDepth: 256,
		Logger:     slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})),
	})
	if err != nil {
		return nil, err
	}
	for _, def := range toolDefinitions() {
		schema, err := json.Marshal(def["inputSchema"])
		if err != nil {
			return nil, fmt.Errorf("tool %v: %w", def["name"], err)
		}
		name, okName := def["name"].(string)
		desc, okDesc := def["description"].(string)
		if !okName || !okDesc {
			return nil, fmt.Errorf("tool %v: name and description must be strings", def["name"])
		}
		if err := ts.AddTool(mcpserver.Tool{Name: name, Description: desc, InputSchema: schema}, s.handle); err != nil {
			return nil, err
		}
	}
	return ts, nil
}

// handle runs one tools/call: callTool builds the result, and it is copied
// into the protocol's shape. The protocol layer has already refused an unknown
// tool and arguments that are not an object.
func (s *Server) handle(ctx context.Context, req *mcpserver.Request) (*mcpserver.Result, error) {
	res := s.callTool(ctx, req.Name, req.Arguments)
	out := &mcpserver.Result{IsError: res["isError"] == true}
	// toolText, toolRawText and toolError build content as []map[string]any;
	// anything else is a programming error, not an empty success.
	blocks, ok := res["content"].([]map[string]any)
	if !ok {
		return nil, fmt.Errorf("tool %s: result content is %T", req.Name, res["content"])
	}
	for _, b := range blocks {
		raw, err := json.Marshal(b)
		if err != nil {
			return nil, err
		}
		out.Content = append(out.Content, raw)
	}
	return out, nil
}

// callTool runs one tool by name and wraps its result as tools/call content.
func (s *Server) callTool(ctx context.Context, name string, args json.RawMessage) map[string]any {
	result, err := s.dispatch(ctx, name, args)
	if err != nil {
		// Tool failures are results, not protocol errors: the model has to see
		// them and decide what to do, and a JSON-RPC error would be swallowed
		// by the client instead.
		return toolError(err)
	}
	// get_usage returns the manual itself, which is Markdown rather than a JSON
	// document — wrapping it in JSON would only make it harder to read. It is
	// told apart here, after dispatch, so that it goes through the same
	// argument check as every other tool.
	if doc, ok := result.(rawText); ok {
		return toolRawText(string(doc))
	}
	return toolText(result)
}

// rawText is a tool result that is already the text to return.
type rawText string

// toolText wraps a payload as MCP text content. Structured data is returned as
// JSON text because that is what the content protocol carries.
func toolText(v any) map[string]any {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return toolError(fmt.Errorf("encode result: %w", err))
	}
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": string(b)}},
	}
}

func toolRawText(s string) map[string]any {
	return map[string]any{"content": []map[string]any{{"type": "text", "text": s}}}
}

func toolError(err error) map[string]any {
	b, mErr := json.Marshal(structuredError(err))
	text := string(b)
	if mErr != nil {
		text = `{"code":"internal_error","message":"could not encode the error"}`
	}
	return map[string]any{
		"isError": true,
		"content": []map[string]any{{"type": "text", "text": text}},
	}
}

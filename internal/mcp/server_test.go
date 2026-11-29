package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nlink-jp/mcp/client"
	"github.com/nlink-jp/mcptool"

	"github.com/nlink-jp/otx-lookup/internal/cache"
	"github.com/nlink-jp/otx-lookup/internal/config"
	"github.com/nlink-jp/otx-lookup/internal/engine"
	"github.com/nlink-jp/otx-lookup/internal/otx"
)

// stubEngine records what it was asked and returns canned answers.
type stubEngine struct {
	anonymous bool
	lookup    *engine.Result
	pulse     *engine.PulseResult
	search    *engine.SearchResult
	err       error

	lastTarget string
	lastOpts   engine.Options
	lastPulse  engine.PulseOptions
	lastQuery  string
	lastID     string
	lastPage   int
	lastLimit  int
}

func (s *stubEngine) Lookup(_ context.Context, target string, opts engine.Options) (*engine.Result, error) {
	s.lastTarget, s.lastOpts = target, opts
	return s.lookup, s.err
}

func (s *stubEngine) Pulse(_ context.Context, id string, opts engine.PulseOptions) (*engine.PulseResult, error) {
	s.lastID, s.lastPulse = id, opts
	return s.pulse, s.err
}

func (s *stubEngine) Search(_ context.Context, query string, page, limit int) (*engine.SearchResult, error) {
	s.lastQuery, s.lastPage, s.lastLimit = query, page, limit
	return s.search, s.err
}

func newServer(t *testing.T, stub *stubEngine) (*Server, *stubEngine) {
	t.Helper()
	cfg := &config.Config{
		BaseURL:      config.DefaultBaseURL,
		DefaultLimit: 10,
		CacheTTL:     24 * time.Hour,
		CacheDir:     t.TempDir(),
	}
	return &Server{
		Cfg:     cfg,
		Cache:   &cache.Store{Dir: cfg.CacheDir},
		Version: "test",
		New: func(anonymous bool) Engine {
			stub.anonymous = anonymous
			return stub
		},
	}, stub
}

// converse feeds newline-delimited requests and returns the decoded responses.
func converse(t *testing.T, s *Server, requests ...string) []map[string]any {
	t.Helper()
	out := serveOverClient(t, openWith(t, s, client.Options{}), strings.Join(requests, "\n"))
	var responses []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("response is not JSON: %v\n%s", err, line)
		}
		responses = append(responses, m)
	}
	return responses
}

// toolPayload pulls the text content out of a tools/call response and decodes
// it, reporting whether the call was flagged as an error.
func toolPayload(t *testing.T, resp map[string]any) (map[string]any, bool) {
	t.Helper()
	result, ok := resp["result"].(map[string]any)
	if !ok {
		t.Fatalf("response has no result: %v", resp)
	}
	isErr, _ := result["isError"].(bool)
	content, ok := result["content"].([]any)
	if !ok || len(content) == 0 {
		t.Fatalf("result has no content: %v", result)
	}
	text, _ := content[0].(map[string]any)["text"].(string)
	var payload map[string]any
	if err := json.Unmarshal([]byte(text), &payload); err != nil {
		return map[string]any{"__text": text}, isErr
	}
	return payload, isErr
}

func TestInitializeAndToolsList(t *testing.T) {
	s, _ := newServer(t, &stubEngine{})
	responses := converse(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	)
	if len(responses) != 2 {
		t.Fatalf("got %d responses, want 2 (a notification must not be answered)", len(responses))
	}

	init := responses[0]["result"].(map[string]any)
	if info := init["serverInfo"].(map[string]any); info["name"] != "otx-lookup" || info["version"] != "test" {
		t.Errorf("serverInfo = %v", info)
	}
	if instr, _ := init["instructions"].(string); !strings.Contains(instr, "get_usage") {
		t.Error("instructions do not tell the agent to call get_usage first")
	}

	tools := responses[1]["result"].(map[string]any)["tools"].([]any)
	names := map[string]bool{}
	for _, tl := range tools {
		m := tl.(map[string]any)
		names[m["name"].(string)] = true
		if _, ok := m["inputSchema"]; !ok {
			t.Errorf("tool %v has no inputSchema", m["name"])
		}
		if d, _ := m["description"].(string); d == "" {
			t.Errorf("tool %v has no description", m["name"])
		}
	}
	for _, want := range []string{ToolLookupIndicator, ToolGetPulse, ToolSearchPulses, ToolCacheStatus, ToolGetUsage} {
		if !names[want] {
			t.Errorf("tools/list is missing %s", want)
		}
	}
}

func TestGetUsageReturnsTheManual(t *testing.T) {
	s, _ := newServer(t, &stubEngine{})
	responses := converse(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_usage","arguments":{}}}`)
	payload, isErr := toolPayload(t, responses[0])
	if isErr {
		t.Fatal("get_usage reported an error")
	}
	text, _ := payload["__text"].(string)
	if !strings.Contains(text, "otx-lookup MCP server") {
		t.Errorf("get_usage did not return the manual: %.120s", text)
	}
}

func TestLookupIndicatorPassesArgumentsThrough(t *testing.T) {
	s, stub := newServer(t, &stubEngine{lookup: &engine.Result{
		Query: "evil.test", Type: "domain", PulsesHeld: 1, PulsesShown: 1,
	}})

	// One frame per line: the transport is newline-delimited, so a request
	// split across lines would arrive as several malformed frames.
	responses := converse(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup_indicator","arguments":{"indicator":"evil.test","sections":["reputation"],"limit":3,"anonymous":true,"refresh":true}}}`)

	payload, isErr := toolPayload(t, responses[0])
	if isErr {
		t.Fatalf("call failed: %v", payload)
	}
	if stub.lastTarget != "evil.test" {
		t.Errorf("target = %q", stub.lastTarget)
	}
	if len(stub.lastOpts.Sections) != 1 || stub.lastOpts.Sections[0] != "reputation" {
		t.Errorf("sections = %v", stub.lastOpts.Sections)
	}
	if stub.lastOpts.Limit != 3 || !stub.lastOpts.Refresh {
		t.Errorf("opts = %+v", stub.lastOpts)
	}
	if !stub.anonymous {
		t.Error("anonymous:true did not reach the engine factory")
	}
	if payload["query"] != "evil.test" {
		t.Errorf("payload = %v", payload)
	}
}

// The fields that decide whether an empty answer means anything must survive
// into the tool result, or an agent will read a failed lookup as a clean one.
func TestLookupResultKeepsTheHonestyFields(t *testing.T) {
	s, _ := newServer(t, &stubEngine{lookup: &engine.Result{
		Query: "paypal.com", Type: "hostname", PulsesHeld: 0, PulsesShown: 0,
		Incomplete: true, Degraded: []string{"type domain: 429"},
		TriedTypes: []string{"domain", "hostname"},
	}})
	responses := converse(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup_indicator","arguments":{"indicator":"paypal.com"}}}`)
	payload, _ := toolPayload(t, responses[0])

	if payload["incomplete"] != true {
		t.Error("incomplete was lost; an agent would read this as a clean indicator")
	}
	if _, ok := payload["degraded"]; !ok {
		t.Error("degraded was lost")
	}
	if _, ok := payload["pulses_held"]; !ok {
		t.Error("pulses_held was lost")
	}
	if _, ok := payload["tried_types"]; !ok {
		t.Error("tried_types was lost")
	}
}

// A required argument left out is mcptool's missing_argument naming it; one
// given blank is the handler's invalid_arguments naming it, with its message.
func TestMissingRequiredArgumentIsNamed(t *testing.T) {
	cl := openWith(t, stubServer(t), client.Options{})
	for tool, field := range map[string]string{"lookup_indicator": "indicator", "get_pulse": "pulse_id", "search_pulses": "query"} {
		te := toolErr(t, cl, tool, `{}`)
		if te.Code != mcptool.CodeMissingArgument || te.Details["argument"] != field || te.Message != `missing required argument "`+field+`"` {
			t.Errorf("%s with no %s: %+v", tool, field, te)
		}
		te = toolErr(t, cl, tool, `{"`+field+`":"  "}`)
		if te.Code != mcptool.CodeInvalidArguments || te.Details["argument"] != field || te.Message != field+" is required" {
			t.Errorf("%s with a blank %s: %+v", tool, field, te)
		}
	}
}

// A misspelled argument is a mistake worth reporting, not one to ignore
// silently — an agent that passes `indicators: true` to lookup_indicator should
// learn that it did nothing.
func TestUnknownArgumentIsRejected(t *testing.T) {
	s, _ := newServer(t, &stubEngine{lookup: &engine.Result{}})
	te := toolErr(t, openWith(t, s, client.Options{}), "lookup_indicator", `{"indicator":"a.test","indicatorz":true}`)
	if te.Code != mcptool.CodeInvalidArguments || te.Details["argument"] != "indicatorz" || te.Message != `unknown argument "indicatorz"` {
		t.Errorf("an unknown argument: %+v", te)
	}
}

// The engine's refusal of an argument names it, with the engine's message
// whole; a failure that is neither the caller's nor OTX's is internal_error,
// not an argument error.
func TestEngineErrorsKeepTheirMeaning(t *testing.T) {
	for _, c := range []struct {
		tool, args string
		err        error
		code, arg  string
	}{
		{"lookup_indicator", `{"indicator":"a.test"}`, &engine.ArgError{Arg: "indicator", Err: errors.New(`"a.test" is not a lookup target`)}, mcptool.CodeInvalidArguments, "indicator"},
		{"lookup_indicator", `{"indicator":"8.8.8.8","sections":["whois"]}`, &engine.ArgError{Arg: "sections", Err: errors.New(`OTX has no "whois" section for IPv4`)}, mcptool.CodeInvalidArguments, "sections"},
		{"get_pulse", `{"pulse_id":"x"}`, &engine.ArgError{Arg: "pulse_id", Err: errors.New("empty pulse id")}, mcptool.CodeInvalidArguments, "pulse_id"},
		{"get_pulse", `{"pulse_id":"x"}`, errors.New("this engine has no pulse support"), mcptool.CodeInternal, ""},
		{"search_pulses", `{"query":"x"}`, errors.New("this engine has no search support"), mcptool.CodeInternal, ""},
	} {
		s, _ := newServer(t, &stubEngine{err: c.err})
		te := toolErr(t, openWith(t, s, client.Options{}), c.tool, c.args)
		var arg any
		if c.arg != "" {
			arg = c.arg
		}
		if te.Code != c.code || te.Details["argument"] != arg || te.Message != c.err.Error() {
			t.Errorf("%s %v: %+v, want %s naming %v", c.tool, c.err, te, c.code, arg)
		}
	}
}

// Upstream failures keep their code and message, on every tool, so an agent
// can branch on them.
func TestUpstreamErrorCodesSurvive(t *testing.T) {
	for _, code := range []string{otx.CodeBadRequest, otx.CodeAuthRequired, otx.CodeNotFound, otx.CodeRateLimited,
		otx.CodeUpstream, otx.CodeNetwork, otx.CodeDecode} {
		up := &otx.Error{Code: code, Message: "upstream says no <&>"}
		for _, call := range []struct{ tool, args string }{
			{"lookup_indicator", `{"indicator":"a.test"}`},
			{"get_pulse", `{"pulse_id":"x"}`},
			{"search_pulses", `{"query":"x"}`},
		} {
			s, _ := newServer(t, &stubEngine{err: up})
			te := toolErr(t, openWith(t, s, client.Options{}), call.tool, call.args)
			if te.Code != code || te.Message != up.Error() {
				t.Errorf("%s %s: %+v, want %s %q", call.tool, code, te, code, up.Error())
			}
		}
	}
}

// A tool failure is a result, not a JSON-RPC error: a protocol error would be
// swallowed by the client instead of reaching the model.
func TestToolFailureIsAResultNotAProtocolError(t *testing.T) {
	s, _ := newServer(t, &stubEngine{err: &otx.Error{Code: otx.CodeNotFound, Message: "gone"}})
	responses := converse(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup_indicator","arguments":{"indicator":"a.test"}}}`)
	if _, ok := responses[0]["error"]; ok {
		t.Error("a tool failure was returned as a JSON-RPC error")
	}
}

// An unknown tool is the protocol module's to refuse (-32602); it no longer
// reaches dispatch as an isError result.
func TestUnknownToolIsAProtocolError(t *testing.T) {
	s, _ := newServer(t, &stubEngine{})
	responses := converse(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"nope","arguments":{}}}`)
	e, _ := responses[0]["error"].(map[string]any)
	if e == nil || int(e["code"].(float64)) != -32602 {
		t.Errorf("unknown tool: %v, want -32602", responses[0])
	}
}

// A feed-dump pulse holds thousands of indicators. The server never spills them
// to a file — it returns the page it was asked for, and the caller walks the
// rest with `page`, so the result is readable by a client with no filesystem.
func TestIndicatorPagingReachesEveryIndicator(t *testing.T) {
	inds := make([]otx.PulseIndicator, 5)
	for i := range inds {
		inds[i] = otx.PulseIndicator{ID: int64(i), Indicator: fmt.Sprintf("x%d.test", i), Type: "domain", IsActive: 1}
	}
	seen := map[string]bool{}
	for page := 1; page <= 3; page++ {
		lo := (page - 1) * 2
		hi := min(lo+2, len(inds))
		var got []otx.PulseIndicator
		if lo < len(inds) {
			got = inds[lo:hi]
		}
		s, _ := newServer(t, &stubEngine{pulse: &engine.PulseResult{
			ID: "p1", Name: "Big", Indicators: got, IndicatorsShown: len(got), IndicatorsHeld: len(inds),
		}})
		req := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_pulse","arguments":{"pulse_id":"p1","indicators":true,"limit":2,"page":%d}}}`, page)
		payload, isErr := toolPayload(t, converse(t, s, req)[0])
		if isErr {
			t.Fatalf("page %d failed: %v", page, payload)
		}
		for _, k := range []string{"indicators_file", "indicators_in_file"} {
			if _, ok := payload[k]; ok {
				t.Errorf("page %d still carries %q — file mediation was not removed", page, k)
			}
		}
		list, _ := payload["indicators"].([]any)
		for _, it := range list {
			seen[it.(map[string]any)["indicator"].(string)] = true
		}
	}
	if len(seen) != len(inds) {
		t.Errorf("paging reached %d of %d indicators: %v", len(seen), len(inds), seen)
	}
}

// Whatever the caller asked for comes back whole: the server has no threshold
// of its own at which it starts holding indicators back.
func TestIndicatorsAlwaysComeBackInline(t *testing.T) {
	inds := make([]otx.PulseIndicator, 5)
	s, _ := newServer(t, &stubEngine{pulse: &engine.PulseResult{ID: "p1", Indicators: inds}})
	responses := converse(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_pulse","arguments":{"pulse_id":"p1","indicators":true}}}`)
	payload, isErr := toolPayload(t, responses[0])
	if isErr {
		t.Fatalf("call failed: %v", payload)
	}
	if _, ok := payload["indicators_file"]; ok {
		t.Error("the server wrote a file")
	}
	if len(payload["indicators"].([]any)) != 5 {
		t.Errorf("the result was truncated: %v", payload["indicators"])
	}
}

func TestCacheStatusReportsTheConfiguration(t *testing.T) {
	s, _ := newServer(t, &stubEngine{})
	responses := converse(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"cache_status","arguments":{}}}`)
	payload, isErr := toolPayload(t, responses[0])
	if isErr {
		t.Fatalf("call failed: %v", payload)
	}
	for _, k := range []string{"dir", "entries", "ttl_hours", "has_key"} {
		if _, ok := payload[k]; !ok {
			t.Errorf("cache_status is missing %q: %v", k, payload)
		}
	}
}

// A live `lookup_indicator` on CVE-2021-44228 with `limit: 3` returned 162 KB —
// 63 KB of it 1,705 tags — and the MCP client refused the result outright. The
// pulse list was correctly capped; the aggregate and the references were not
// bounded by anything.
func TestLargeAggregateIsTrimmedWithAccounting(t *testing.T) {
	tags := make([]engine.Counted, 1705)
	for i := range tags {
		tags[i] = engine.Counted{Value: fmt.Sprintf("tag-%d", i), Pulses: 1}
	}
	refs := make([]string, 232)
	for i := range refs {
		refs[i] = fmt.Sprintf("https://example.test/report/%d", i)
	}
	s, _ := newServer(t, &stubEngine{lookup: &engine.Result{
		Query: "CVE-2021-44228", Type: "cve", PulsesHeld: 50, PulsesShown: 3,
		References: refs,
		Context: engine.Context{
			Tags:        tags,
			Adversaries: []engine.Counted{{Value: "APT-X", Pulses: 4}},
		},
	}})

	responses := converse(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup_indicator","arguments":{"indicator":"CVE-2021-44228","limit":3}}}`)
	payload, isErr := toolPayload(t, responses[0])
	if isErr {
		t.Fatalf("call failed: %v", payload)
	}

	// The documented fields stay at the top level — trimming must not reshape
	// the result an agent was taught to read.
	if payload["pulses_held"].(float64) != 50 || payload["type"] != "cve" {
		t.Errorf("the result shape changed: %v", payload)
	}

	ctx := payload["context"].(map[string]any)
	if n := len(ctx["tags"].([]any)); n != contextTopN {
		t.Errorf("tags = %d, want %d", n, contextTopN)
	}
	// A category that fits is left alone.
	if n := len(ctx["adversaries"].([]any)); n != 1 {
		t.Errorf("adversaries = %d, want 1 (nothing to trim)", n)
	}
	if n := len(payload["references"].([]any)); n != referencesTopN {
		t.Errorf("references = %d, want %d", n, referencesTopN)
	}

	// Nothing may vanish silently.
	omitted := payload["context_omitted"].(map[string]any)
	if omitted["tags"].(float64) != float64(1705-contextTopN) {
		t.Errorf("context_omitted.tags = %v", omitted["tags"])
	}
	if _, ok := omitted["adversaries"]; ok {
		t.Error("a category that was not trimmed appears in context_omitted")
	}
	if payload["references_omitted"].(float64) != float64(232-referencesTopN) {
		t.Errorf("references_omitted = %v", payload["references_omitted"])
	}
	if note, _ := payload["note"].(string); !strings.Contains(note, "omitted") {
		t.Errorf("note does not explain the trimming: %q", note)
	}

	// And the whole point: the result now fits.
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) > 32*1024 {
		t.Errorf("trimmed result is still %d bytes", len(encoded))
	}
}

// A result that needs no trimming must carry none of the accounting fields.
func TestSmallResultIsNotAnnotated(t *testing.T) {
	s, _ := newServer(t, &stubEngine{lookup: &engine.Result{
		Query: "quiet.test", Type: "domain",
		Context: engine.Context{Tags: []engine.Counted{{Value: "c2", Pulses: 1}}},
	}})
	responses := converse(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup_indicator","arguments":{"indicator":"quiet.test"}}}`)
	payload, _ := toolPayload(t, responses[0])

	for _, k := range []string{"context_omitted", "references_omitted", "note", "full_result_file"} {
		if _, ok := payload[k]; ok {
			t.Errorf("an untrimmed result carries %q", k)
		}
	}
}

// Trimming the aggregate tail must never make it unreachable: context_top
// raises the cut, which is what replaced writing the full result to a file.
func TestContextTopRaisesTheAggregateCut(t *testing.T) {
	tags := make([]engine.Counted, 100)
	for i := range tags {
		tags[i] = engine.Counted{Value: fmt.Sprintf("tag-%d", i), Pulses: 1}
	}
	newSrv := func() *Server {
		s, _ := newServer(t, &stubEngine{lookup: &engine.Result{
			Query: "evil.test", Type: "domain", Context: engine.Context{Tags: tags},
		}})
		return s
	}
	tagsIn := func(payload map[string]any) int {
		ctx, _ := payload["context"].(map[string]any)
		list, _ := ctx["tags"].([]any)
		return len(list)
	}

	payload, _ := toolPayload(t, converse(t, newSrv(),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup_indicator","arguments":{"indicator":"evil.test"}}}`)[0])
	if n := tagsIn(payload); n != contextTopN {
		t.Errorf("default cut kept %d tags, want %d", n, contextTopN)
	}
	if _, ok := payload["full_result_file"]; ok {
		t.Error("the server wrote a file")
	}

	payload, _ = toolPayload(t, converse(t, newSrv(),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup_indicator","arguments":{"indicator":"evil.test","context_top":-1}}}`)[0])
	if n := tagsIn(payload); n != 100 {
		t.Errorf("context_top:-1 kept %d tags, want all 100", n)
	}
	if _, ok := payload["context_omitted"]; ok {
		t.Errorf("nothing was omitted, so context_omitted must be absent: %v", payload["context_omitted"])
	}
}

// A result is written as mcptool writes a value: one line, and <, > and &
// kept as they are; get_usage is the manual as plain text.
func TestResultsAreOneLineWithHTMLKept(t *testing.T) {
	s, _ := newServer(t, &stubEngine{lookup: &engine.Result{Query: "https://a.test/?x=<b>&y"}})
	cl := openWith(t, s, client.Options{})
	text, isErr := callText(t, cl, "lookup_indicator", `{"indicator":"https://a.test/?x=<b>&y"}`)
	if isErr || strings.Contains(text, "\n") || !strings.Contains(text, `"https://a.test/?x=<b>&y"`) {
		t.Errorf("result text: %s", text)
	}
	if text, isErr := callText(t, cl, "get_usage", `{}`); isErr || text != UsageDoc() {
		t.Error("get_usage is not the manual as plain text")
	}
}

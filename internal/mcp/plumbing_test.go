package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nlink-jp/mcp/client"

	"github.com/nlink-jp/otx-lookup/internal/engine"
)

// get_pulse's and search_pulses' arguments reach the engine as given, and
// anonymous reaches the engine factory.
func TestPulseAndSearchArgumentsReachTheEngine(t *testing.T) {
	stub := &stubEngine{pulse: &engine.PulseResult{}, search: &engine.SearchResult{}}
	s, _ := newServer(t, stub)
	cl := openWith(t, s, client.Options{})
	if _, isErr := callText(t, cl, ToolGetPulse, `{"pulse_id":"p1","indicators":true,"limit":7,"page":3,"anonymous":true,"refresh":true}`); isErr {
		t.Fatal("get_pulse failed")
	}
	want := engine.PulseOptions{Indicators: true, Limit: 7, Page: 3, Refresh: true}
	if stub.lastID != "p1" || stub.lastPulse != want || !stub.anonymous {
		t.Errorf("get_pulse: id %q, %+v, anonymous %v; want p1 %+v true", stub.lastID, stub.lastPulse, stub.anonymous, want)
	}
	if _, isErr := callText(t, cl, ToolSearchPulses, `{"query":"q","limit":5,"page":2}`); isErr {
		t.Fatal("search_pulses failed")
	}
	if stub.lastQuery != "q" || stub.lastPage != 2 || stub.lastLimit != 5 || stub.anonymous {
		t.Errorf("search_pulses: %q page %d limit %d anonymous %v", stub.lastQuery, stub.lastPage, stub.lastLimit, stub.anonymous)
	}
}

// cache_status is pinned whole.
func TestCacheStatusIsPinnedWhole(t *testing.T) {
	s, _ := newServer(t, &stubEngine{})
	text, isErr := callText(t, openWith(t, s, client.Options{}), ToolCacheStatus, `{}`)
	st := s.Cache.Stat()
	want := map[string]any{
		"dir": st.Dir, "entries": st.Entries, "bytes": st.Bytes, "oldest": st.Oldest, "newest": st.Newest,
		"ttl_hours": s.Cfg.CacheTTL.Hours(), "has_key": false,
		"note": "The TTL is applied at read time, so lowering it in the config expires entries already on disk. " +
			"Keyed and anonymous answers are cached separately.",
	}
	b, _ := json.Marshal(want)
	var got, exp any
	_ = json.Unmarshal([]byte(text), &got)
	_ = json.Unmarshal(b, &exp)
	gb, _ := json.Marshal(got)
	eb, _ := json.Marshal(exp)
	if isErr || string(gb) != string(eb) {
		t.Errorf("cache_status = %s\nwant %s", text, eb)
	}
}

// The tools are listed in toolDefinitions' order, which a client shows them in.
func TestTheToolOrderIsPinned(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, _ := newServer(t, &stubEngine{})
	list, err := openWith(t, s, client.Options{}).ListTools(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, tl := range list.Tools {
		got = append(got, tl.Name)
	}
	if want := "lookup_indicator,get_pulse,search_pulses,cache_status,get_usage"; strings.Join(got, ",") != want {
		t.Errorf("tools = %v, want %s", got, want)
	}
}

// references_top raises the reference cut as context_top raises the
// aggregate's: the default keeps 25 and counts the rest, a larger value keeps
// that many, -1 keeps them all.
func TestReferencesTopRaisesTheReferenceCut(t *testing.T) {
	refs := make([]string, 60)
	for i := range refs {
		refs[i] = "https://ref.test/" + strings.Repeat("r", i+1)
	}
	for _, c := range []struct {
		args          string
		kept, omitted int
	}{
		{`{"indicator":"evil.test"}`, referencesTopN, 60 - referencesTopN},
		{`{"indicator":"evil.test","references_top":40}`, 40, 20},
		{`{"indicator":"evil.test","references_top":-1}`, 60, 0},
	} {
		s, _ := newServer(t, &stubEngine{lookup: &engine.Result{Query: "evil.test", Type: "domain", References: refs}})
		text, isErr := callText(t, openWith(t, s, client.Options{}), ToolLookupIndicator, c.args)
		var got struct {
			References        []string `json:"references"`
			ReferencesOmitted int      `json:"references_omitted"`
			Note              string   `json:"note"`
		}
		_ = json.Unmarshal([]byte(text), &got)
		if isErr || len(got.References) != c.kept || got.ReferencesOmitted != c.omitted {
			t.Errorf("%s: kept %d omitted %d, want %d and %d", c.args, len(got.References), got.ReferencesOmitted, c.kept, c.omitted)
			continue
		}
		// The first ones are kept, in order: the cut drops the tail.
		if strings.Join(got.References, " ") != strings.Join(refs[:c.kept], " ") {
			t.Errorf("%s: kept %v, want the first %d", c.args, got.References, c.kept)
		}
		if c.omitted > 0 && !strings.Contains(got.Note, fmt.Sprintf("%d references were omitted", c.omitted)) {
			t.Errorf("%s: the note does not count the omitted references: %q", c.args, got.Note)
		}
	}
}

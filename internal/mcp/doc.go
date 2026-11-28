// Package mcp is otx-lookup's stdio MCP server, speaking both eras of the
// protocol through nlink-jp/mcp's server.ToolServer (ADR-0001), exposing
// lookup_indicator, get_pulse, search_pulses, cache_status and get_usage.
//
// get_usage is canonical: the mcp-tactics skill deliberately documents no
// parameters, so the embedded manual is what an agent reads before its first
// call. Tool errors are structured JSON ({code, message}).
//
// The server ends at end of input, answering every request that arrived, or
// on SIGINT or SIGTERM; notifications/cancelled cancels the one call it names.
package mcp

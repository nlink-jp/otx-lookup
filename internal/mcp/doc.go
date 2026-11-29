// Package mcp is otx-lookup's stdio MCP server, speaking both eras of the
// protocol through nlink-jp/mcp (ADR-0001), on nlink-jp/mcptool's tool
// conventions (ADR-0002), exposing
// lookup_indicator, get_pulse, search_pulses, cache_status and get_usage.
//
// get_usage is canonical: the mcp-tactics skill deliberately documents no
// parameters, so the embedded manual is what an agent reads before its first
// call. Tool errors are structured JSON ({code, message, details}); an
// argument error is invalid_arguments or missing_argument naming the argument.
//
// The server ends at end of input, answering every request that arrived, or
// on SIGINT or SIGTERM; notifications/cancelled cancels the one call it names.
package mcp

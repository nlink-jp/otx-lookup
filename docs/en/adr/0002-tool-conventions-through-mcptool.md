# ADR-0002: Take the tool conventions from nlink-jp/mcptool

| Item | Value |
|-------|-----|
| Status | **Accepted** (2026-11-29) |
| Date | 2026-11-29 |
| Binds | otx-lookup |
| Decision makers | nlink-jp maintainers |
| Triggered by | Organization ADR-031 (the MCP tool conventions live in one module, and servers stop copying them). Issue nlink-jp/otx-lookup#2 |

## Context

ADR-0001 moved the protocol layer onto nlink-jp/mcp. The conventions above it were still copied into this repository:
- the shell in `internal/mcp/server.go` (`handle`, `callTool`, `toolText`, `toolRawText`, `toolError`) and `structuredError`
- `decodeArgs`, `argNames`, `argError`
- the serving hook (`notifyContext`) and `(*Server).Serve`
- the three probes and the client-over-pipe tests

otx-lookup is a lookup with structured errors (`{code, message}`): family B of mcptool's migration policy, whose reference implementation is shodan-lookup (its ADR-0002).

## Decision

Follow mcptool's migration policy (`docs/en/migration.md`, through v0.1.5). The items that apply here:

1. **Registering the tools (policy §2.1)**:
   - `lookup_indicator`, `get_pulse` and `search_pulses` are registered with `mcptool.Add`, each with its own argument struct.
   - `cache_status` and `get_usage` are registered with `AddNoArgs`. Their schemas have an empty `properties: {}`, closed by `closeSchemas`, which stays.
   - The schemas and the structs had the same set of names (registration checks it).
   - `(*Server).Serve` becomes `(*Server).Build`, which returns a `*mcptool.Server` (`New` is already the name of the field that builds an engine).
2. **Handlers and errors (policy §2.2)**: argument errors move from today's `invalid_argument` to mcptool's two codes (the user's decision, 2026-11-28).

| Failure | Code today | Code from now | details |
|---|---|---|---|
| `indicator`, `pulse_id` or `query` left out, or `null` | `invalid_argument` | `missing_argument` (mcptool) | `argument: <name>` |
| `indicator`, `pulse_id` or `query` blank | `invalid_argument` | `invalid_arguments` | `argument: <name>` |
| `indicator` cannot be parsed (malformed, a control character, ...) | `invalid_argument` | `invalid_arguments` | `argument: "indicator"` |
| A `sections` entry the indicator type does not have | `invalid_argument` | `invalid_arguments` | `argument: "sections"` |
| An unknown name, a wrong type | `invalid_argument` | `invalid_arguments` (mcptool) | `argument: <name>` |
| OTX's failures | `bad_request`, `auth_required`, `not_found`, `rate_limited`, `upstream_error`, `network_error`, `decode_error` | unchanged | — |
| The result cannot be encoded, an internal error | `invalid_argument` | `internal_error` (mcptool) | — |

   - Messages stay as they are, the engine's checks' included. A call without a required argument is refused by mcptool, so its message changes from `… is required` to mcptool's `missing required argument "…"` (a blank argument keeps today's message). A result that cannot be encoded is worded mcptool's `the result could not be encoded` instead of `encode result: …`.
   - The engine says which argument it refused with `engine.ArgError` (`indicator`, `sections`, `pulse_id`). The message stays the check's own, which the error wraps. The handler only turns that into the argument's name and copies no check. The CLI reads only the message and `otx.Code`, so its behaviour does not change.
   - An OTX failure (`otx.Error`) keeps its code. Anything else is mcptool's `internal_error`.
   - `get_usage` still returns the manual as plain text (`mcptool.Text`).
3. **Serving (policy §2.3)**: `runMCP` builds the server with `(*Server).Build` and runs it with `serve.Run`. `notifyContext` goes. The signal test uses the `serve.NotifyContext` hook, and the streams are passed in `serve.Options`. mcptool's default options (`Workers` 1, `QueueDepth` 256, a log of Warn and above to stderr) are the values used until now (ADR-0001 decision 2). A cancellation stops the engine through the call's ctx, as before (ADR-0001 decision 5). `Serve`'s refusal of a nil input goes: `serve.Run` takes nil to mean stdin, and `runMCP` always passes an input.
4. **Tests (policy §5)**:
   - The tool tests sit on `tooltest`. The tests written as request lines stay, on a shim (`serveOverClient`) that turns each line into a call on a `tooltest` client.
   - One `tooltest.ProbeMatrix` and one `tooltest.SchemaContract` (no tool returns a path).
   - Every failure code has at least one test at the MCP level. Messages are compared whole.
   - Before and after are compared with `mcpsnap` (before: v0.3.0, with the key unset; every call it sends is refused while the arguments are read, so nothing reaches OTX).
5. **Dependency**: add `github.com/nlink-jp/mcptool` v0.1.5 (floor v0.1.1; ADR-031 §3). `github.com/nlink-jp/mcp` becomes v0.4.0 (mcptool requires it).
6. **Version**: a minor bump (v0.4.0).

## What changes outside (from mcptool's detailed design §5.1)

- A value's JSON is one line (no more indentation). The values are the same.
- `<`, `>` and `&` arrive as they are, not as `\u003c`, `\u003e`, `\u0026`. The values are the same. Concretely:
  - result values: the echoed `query` (a URL indicator can hold `&`); the pulse names, descriptions, authors, tags, references and other text the community wrote; the extra `sections` OTX answered, returned as they are.
  - error texts: OTX's error bodies; OTX failure messages that quote the request path (which holds the caller's indicator or pulse_id — a URL indicator can hold `&`); the request URL in a `network_error`'s `request …` message (a search always holds `&`); the checks' and decoder's messages that quote the caller's indicator, `sections` name, pulse_id or query; mcptool's `unknown argument "…"`, which quotes the caller's name.
- Argument errors take the codes in the table above, with the name in `details.argument`. An unknown name or a wrong type reads `unknown argument "…"` or `argument "…" must be …`.
- In a call with several errors, the one reported first may change (unknown, then required, then type).
- The recovery table in the manual (`usage.md`) is rewritten with the codes above.

These changes go in one commit. Each comes from replacing the shell with mcptool, and none can be had apart from the others.

## Defects found (closed by the migration; those fixed in a commit of their own say so)

- A failure that was neither the caller's nor OTX's (a result that could not be encoded, an internal error) came back as `invalid_argument`, telling the caller to fix arguments that were fine. It is `internal_error` (item 2 above).
- A redirect to another host carried the `X-OTX-API-KEY` header (net/http forwards custom headers other than `Authorization` and `Cookie` to the redirect's host; measured in a test). A redirect to another host now drops the key, and one from https to http is refused (the `security(otx)` commit).
- The MCP server's diagnostics (a stdin that cannot be read, a malformed request) went to the process's stderr, not to the one the `mcp` subcommand was given (the defect vpn-lookup fixed in v0.2.0). They come in through `Server.Log` and go to the subcommand's stderr (the `fix(mcp)` commit; found by the independent pass).

## Consequences

- `internal/mcp` keeps only the tools, the schemas and the aggregate cut.
- A defect in the conventions is fixed once in mcptool and arrives here when the floor is raised.

## Alternatives considered

| Option | Why not |
|---|---|
| Keep the shell and call mcptool inside it | The copy stays, and ADR-031 §6's check (no `ToolServer` built outside mcptool) fails |
| Let the handler run the indicator and `sections` checks before the engine | Two copies of one check; fixing one leaves the CLI and MCP apart. An engine error that carries the argument's name is enough |

## References

- Organization ADR-031, ADR-030, ADR-021 §4
- nlink-jp/mcptool v0.1.5: `docs/en/migration.md`, `docs/en/design.md` §5.1
- ADR-0001, shodan-lookup's ADR-0002
- Issue nlink-jp/otx-lookup#2

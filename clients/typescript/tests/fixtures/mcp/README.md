# Registry MCP exchanges

The call and tool refusal follow the Casework binding in
[`serve.rs`](../../../../../crates/registry-mcp/tests/serve.rs), with synthetic
payload values. The HTTP refusal tests read the shared edge's
[golden responses](../../../../../crates/registry-mcp-edge/tests/golden/refusals.json).
Initialization, tool listing and the unknown-tool response use the shared
[handler](../../../../../crates/registry-mcp-edge/src/handler.rs) and its
locked rmcp 3.11.0 source. Its stateless Streamable HTTP handler negotiates
`2025-11-25` on the initialize flow, accepts the acknowledgement as an empty
HTTP 202 exchange, and uses the protocol version header on subsequent calls.
The maintained gateway returns JSON without a session ID. These are
source-derived fixtures.

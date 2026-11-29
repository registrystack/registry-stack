# Registry MCP exchanges

The call and tool refusal follow the Casework binding in
[`serve.rs`](../../../../../crates/registry-mcp/tests/serve.rs), with synthetic
payload values. The HTTP refusals replay the shared edge's
[golden responses](../../../../../crates/registry-mcp-edge/tests/golden/refusals.json).
Initialization, tool listing and the unknown-tool response use the shared
[handler](../../../../../crates/registry-mcp-edge/src/handler.rs) and its
locked MCP SDK. The maintained gateway returns JSON without a session ID.

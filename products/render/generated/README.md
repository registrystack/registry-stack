`registry-render.openapi.json` is the hand-maintained HTTP contract, not generator output: edit it directly. `crates/registry-render/tests/serve_seal.rs` pins the served document to these bytes.

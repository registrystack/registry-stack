// SPDX-License-Identifier: Apache-2.0
use std::io::{self, Write};

fn main() -> io::Result<()> {
    use registry_flow_host::installation::{schema, schema_v2};
    let bytes = match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [] => schema()?,
        [version] if version == "v1alpha2" => schema_v2()?,
        _ => return Err(io::Error::other("expected no arguments or v1alpha2")),
    };
    io::stdout().write_all(&bytes)
}

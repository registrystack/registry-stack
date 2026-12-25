# Sigstore trust root

`trusted_root.json` is an unchanged copy of the public Sigstore trust root. The
publisher check in `src/publisher.rs` compiles it into `rstack`, so the check
needs no network.

| | |
|---|---|
| Source | <https://github.com/sigstore/root-signing/blob/c9bda74ad2221f938f7d2e0295ca3aad2da710a8/targets/trusted_root.json> |
| Copied | 2026-12-24 |
| SHA-256 | `6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66` |

To take a newer copy, download the file from the `main` branch of that
repository, compare it with this one, update the table, and run
`cargo test -p registry-rstack publisher`. Every public release must still be
accepted. Do not add another trust root and do not edit the file by hand.

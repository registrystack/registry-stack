# v0.60.0 predecessor whose populations search text

`package/` is a production package sealed by the released `bregctl` 0.60.0
(`bregctl-v0.60.0-linux-amd64`, checked against the release `SHA256SUMS`). Its
two statistical populations use `startswith` and `contains`, and one compares a
decimal field with a whole number wider than 64 bits. v0.60.x accepted all three
in a population. An authored project of this release cannot write the two string
functions, so only the reader of sealed packages holds them.

It was produced as an adopter would: `bregctl test` against a disposable
TLS-only PostgreSQL, then `bregctl package`. The names are fictitious. Do not
edit any file under `package/`: every byte is bound by `SHA256SUMS` and the
manifest.

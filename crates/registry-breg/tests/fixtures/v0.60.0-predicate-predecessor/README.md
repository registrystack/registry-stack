# v0.60.0 predecessor with every retired condition form

`package/` is a production package sealed by the released `bregctl` 0.60.0
(`bregctl-v0.60.0-linux-amd64`, checked against the release `SHA256SUMS`). Its
project writes each condition form that v0.61.0 replaced with one predicate
grammar: the comparisons of a commit guard and `revision: unchanged`, Evidence
`requires`, unique constraint, disclosure, Record hook and timer conditions, and
a statistical population filter. Some are in the project, some in a module.

The package is itself a v0.60.0 successor, so its manifest embeds the compiled
model it migrated from, in the same old forms.

It was produced as an adopter would: `bregctl test` against a disposable
TLS-only PostgreSQL, then `bregctl package`, first for a version without
`inspection.remarks` and then for this one with `--baseline-package`. The names
and the Evidence key are fictitious. Do not edit any file under `package/`:
every byte is bound by `SHA256SUMS` and the manifest.

`successor/` is the same registry in the v0.61.0 forms, and nothing else
changed. `src/package/tests/predecessor_predicates.rs` upgrades one to the other.

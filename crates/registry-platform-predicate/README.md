# registry-platform-predicate

Product-neutral predicate language shared by Registry Stack products.

This crate owns:

- the predicate syntax tree (`PredicateExpr`, `FieldTest`, `Operand`, `ScalarValue`),
- strict YAML decoding and serialization (via `registry-platform-yaml`),
- the OData-style `$filter` parser producing the same tree,
- site-profile type checking and authored limits (`predicate.*` diagnostics),
- exact decimal and PostgreSQL microsecond-precision timestamp comparisons,
- the two-valued Rust evaluator (null/missing/wrong-type is `false`, except `isNull: true`),
- plain-English `explain` wording, and
- the shared YAML conformance fixtures and runner.

Consuming products own their field classification, encryption rules, disclosure
policies, SQL rendering, row policies, and time zone resolution. This crate
carries no dependency on any product runtime.

# Restored definitions fixture

Holds one definition of every kind whose text a logical restore changes and
whose meaning it does not: a row policy with three or more pairs in
`(a, b) IN (...)`, a `disclosureConditions` entry with `withhold: record` and
`in` on a string field, derived SQL with `IN` on a string field, a
`requiredWhen` and an `allowedWhen` with `in` on a string field, and a `unique`
constraint with such a `when`.

`products/breg/scripts/test-backup-restore.sh` restores a dump of it with
`pg_dump` and `pg_restore`. The PostgreSQL test
`postgres_restored_definitions` reads its definitions again beside those of the
other projects.

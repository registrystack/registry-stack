# Proposal rows stored by v0.60.0

The rows of `registry_internal.registry_proposal_*` and of the target Records
exactly as the code at tag `v0.60.0` stored them, exported with `to_jsonb`.
Their submissions precede `evaluationContract`. Those with commit guards or
Evidence requirements froze them in the older form.

- `guarded.json`: one submitted, one applied and one cancelled Proposal.
- `rejected.json`: one Proposal whose review authority rejected it.
- `unconditional.json` and `automatic-unconditional.json`: one submitted
  Proposal each, of the same project without `commitGuards`. The second has a
  pending automatic application job.
- `automatic-evidence.json`: one submitted Proposal with a commit Evidence
  rule and a pending automatic application job.

They were made at that tag with the tests' own projects, over HTTP, in
`tests/postgres_proposal_guard_failure.rs` and `tests/postgres_proposal.rs`,
with an extra test that ran the commands and wrote the rows. The projects,
principals and names are fictitious. Do not edit the rows: the effect digest
of each submission binds its snapshot.

`tests/postgres_proposal_guard_failure.rs` restores them, and replaces only
`owner_reference`, which each installation derives from its own key.

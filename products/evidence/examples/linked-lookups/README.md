# Linked Evidence lookups

This synthetic project asks two questions. Each Source has a single reviewed
Adapter route. A unique first answer supplies one identifier for a second
request. The caller cannot choose either endpoint.

| Question | First request | Second request | What Evidence signs |
| --- | --- | --- | --- |
| Is the candidate a member of this household? | Search by a stable household reference, such as `S-41`. | Fetch the complete roster for the exact returned household ID. | A Boolean under `is-member`. |
| Which region contains the subject's residence? | Fetch the person by record ID. | Read the exact district that the person record names. | `north` or `south` under `region`. |

Each request needs an organizational service grant for the stated purpose,
audience and subject roles. See [the definitions](evidence.yaml) and
[the local grants](dev-authority.yaml). Answers are bound to the audience
and valid for 300 seconds. Source identifiers and rosters remain private.

## Check and replay

Copy this directory to a writable location. From the copy, run these commands
with `evidencectl` and `evidence` built from the same checkout as this example.
With a matching managed installation, use `rstack evidence` in place of `evidencectl`.

```sh
umask 077
evidencectl keygen signing --output-dir .generated/secrets
evidencectl keygen secret --output .generated/secrets/audit-hmac-key
evidencectl keygen secret --output .generated/secrets/subject-binding-hmac-key
evidencectl check . --target local-target.yaml --posture development
evidencectl test . --target local-target.yaml --posture development
```

Replay uses the recorded exchanges in [fixtures](fixtures/). The local target
names independent loopback origins and credential references. Replay needs
no provider accounts or running registers.

## Review each link

The [household search](adapter-packs/households/pack.yaml) accepts a household
reference. A name such as Willow cannot resolve a household. Only the
returned ID enters the roster request. The provider must echo that ID and
certify a complete roster of 0 to 100 distinct member IDs in one reply.
Evidence keeps the candidate ID out of both requests. After the roster
arrives, the [membership derivation](functions/membership.rhai) checks that
the ID starts with `M-` followed by two uppercase ASCII letters or digits.
An invalid ID yields no assertion. If the ID is valid and absent from a
complete roster, Evidence signs false. This includes an empty roster.

For example, both `HH-007` and `HH-008` include `M-02` in the positive
HTTP tests. Either roster gives the answer `true`. The first lookup still
determines exactly which roster Evidence may request. A name that moves
between households cannot establish which one the caller meant.

| Second request for the same answer | What the roster provider learns | What Evidence receives |
| --- | --- | --- |
| Reviewed `GET /households/HH-007/members` | Household ID | Complete roster, including `M-01` and `M-02` |
| Hypothetical direct check with `candidate=M-02` | Household ID and candidate ID | Membership Boolean |

The direct check would disclose the candidate to a new recipient. It needs
separate approval and is excluded from this project.

The [district lookup](adapter-packs/districts/pack.yaml) uses the same
`residence-region` request and output contract as the [standalone
project](../standalone/). Its changed acquisition and derivation give it a
different configuration revision. The provider must echo the resolved
district ID. Only code `N` or `S` reaches the [region
derivation](functions/residence.rhai).

Both searches report zero, one or two matches, with two meaning multiple.
Zero and multiple matches stop before the second request and return
`evidence.unavailable`. A missing, incomplete, ambiguous or mismatched
second record returns `source.unavailable`. None of those failures produces
a signed answer.

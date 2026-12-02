# Organisation stewardship

A steward manages who belongs to an organisation. The registry, not the
token, decides which organisation that is.

- `registrar` registers organisations in their jurisdiction. They register
  facilities, rename organisations, and name and end each organisation's
  stewards through Actions: `register-facility`, `rename-organisation`,
  `name-steward`, which creates an active `stewardship` record, and
  `end-stewardship`, which deactivates one. Only the registrar changes
  stewardships, so a steward can never appoint a steward, themselves
  included. The Actions that name an organisation accept only one in the
  registrar's jurisdiction, and the registrar holds no direct write on
  `facility` or `stewardship`.
- `organisation-steward` reads the organisations a live stewardship names for
  them, by each organisation's own identifier, and reads their members. It
  changes members only through two Actions: `appoint-member` creates an active
  membership, and `remove-member` deactivates one. The profile holds no direct
  record write.
- `member` reads the facilities of the organisations a live membership names
  for them.

`service.yaml` defines one role per job. The issuer decides who may hold a
job. No role lists a claim that names an organisation: which organisations a
person stewards or belongs to are records in the registry, checked live in the
same transaction as each request. Removing a member or ending a stewardship
takes effect on the next request, not when a token expires.

BReg allows one active row per organisation and principal in every
membership source, so a person holds at most one active appointment per
organisation. Removing a member deactivates the row, and appointing the same
person again creates a new one, so the earlier rows remain as the record of
past appointments.

Organisations, facilities and stewardships each carry a `jurisdiction`, and
every registrar grant is bounded by the registrar's `jurisdiction` claim, so a
registrar registers and names stewards only in their own jurisdiction.

Check the project and its journey, then run it with `rstack dev`:

```bash
bregctl check .
bregctl check . --file tests/journeys.yaml
rstack dev start . --ttl 1h
```

`rstack dev start` runs `tests/journeys.yaml` before serving the package: the
registrar names a steward, the steward appoints and removes a member, and the
removed member is refused. The steward cannot appoint into an organisation
they do not steward, a second steward without a stewardship cannot appoint
into the first organisation, and a registrar cannot name a steward of, or
register a facility for, another jurisdiction's organisation. Stop the run with `rstack dev stop RUN`.

See [Require a current membership](https://docs.registrystack.org/configure/breg-access/#require-a-current-membership)
for the membership rules this example uses.

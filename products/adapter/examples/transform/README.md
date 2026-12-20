# Join a district's local files

A district has three synthetic exports. Two pupils share the identifier
`U1` in different districts. One pupil has two enrolments. Check that each
enrolment reaches the right pupil and school and that a pupil with no
enrolments still appears.

Use the experimental [registry-transform CLI](../../../../crates/registry-transform/README.md)
from a matching source checkout. Build once with
`cargo build --locked -p registry-transform` and put that build's debug
directory on your path. On macOS use the
[workspace build helper](../../../../scripts/cargo-runtime-library-path.sh)
to include the native runtime libraries. The commands below run offline
from the repository root. Use an empty destination directory you control.

```sh
example=products/adapter/examples/transform/district
out="$(mktemp -d)"
registry-transform check "$example/district.mapping.yaml"
registry-transform run "$example/district.mapping.yaml" \
  --dataset "schools=$example/schools.json" \
  --dataset "pupils=$example/pupils.json" \
  --dataset "enrollments=$example/enrollments.json" \
  --output "$out/district.json"
```

Compare the result with [expected.json](district/expected.json).
The first pupil's two school names must be `Fjord` and `Bay` in that
order. The second has `Fjord`. The last has an empty `enrollments` array.
The order of the school file and the order of the flags make no difference.
A second run needs a new output filename.

## Follow one enrolment

The [mapping](district/district.mapping.yaml) first matches pupils to
enrolments using the pair `(district, id)` and `(district, pupilId)`.
It calls each pupil's list `registrations`. The left join keeps every pupil.
The next join resolves one school for each registration.

```yaml
- from: registrations
  with: schools
  as: campus
  type: inner
  cardinality: many-to-one
  requireAll: left
  "on":
    - { left: district, right: district }
    - { left: schoolId, right: id }
```

The first enrolment's key is `("N", "S1")`. The school with key
`("S", "S1")` belongs to a different district. Keys compare non-empty
strings exactly, including case and leading zeros. A number or a missing
component fails with `mapping.invalid-key`.

The nested `each` writes only these fields for each registration.

```yaml
- target: enrollments
  each:
    from: registrations
    uniqueBy: id
    assignments:
      - { target: id, from: id }
      - { target: schoolId, from: campus.id }
      - { target: schoolName, from: campus.name }
```

The first item is `{"id":"E1","schoolId":"S1","schoolName":"Fjord"}`.
Use `one-to-one` when keys must be unique on both sides, `one-to-many`
for a unique left side and `many-to-one` for a unique right side.
Duplicates fail even on an unused row. For many-to-many data, include a
linking file with its own identifiers, as the enrolment file does here.

An `inner` join drops a left row with no surviving match. A `left` join
keeps it with an empty list or an absent single reference. Decide which
losses the owner permits. Set `requireAll` to `left`, `right` or `both`
to require coverage of those input rows, including after later filtering.
Here the first join requires every enrolment to have a pupil and the
second requires every enrolment to have a school.

## Diagnose a refusal

Copy `schools.json` into `"$out"` and change the northern school's
`S2` identifier to `S9` in the copy. Run the same command using
`--dataset "schools=$out/schools.json"` and `--output "$out/retry.json"`.
Expect `mapping.relationship` at `campus` and no `retry.json`.
The diagnostic names the relationship without exposing the row.
Compare the two key columns in the local files, correct the copy, then
rerun the command. Compare the full result again before release.

## Choose a smaller example

| Task | Input and expected result |
| --- | --- |
| Return only each contact's ID and name | [Site](site/site.mapping.yaml) drops the extra property in [each contact](site/input.json). [Check the result](site/expected.json). |
| Verify a pupil's enrolments and look up a role | [School](school/school.mapping.yaml) uses [one object](school/input.json) and the [pupil pack](../pupil-consultation/pack.yaml). [Check the result](school/expected.json). |
| Keep member order while resolving clinics | [Household](household/household.mapping.yaml) joins [members and clinics](household/input.json). [Check the result](household/expected.json). |
| Check references after mapping | [Graph](graph/graph.mapping.yaml) provides the JSON for a separate [offline graph check](../offline-graph/README.md). |

Use the `out` directory from the district example, or set `out="$(mktemp -d)"`.
The site example keeps only approved contact fields.
The school example also needs the code table from the pupil pack.

```sh
site=products/adapter/examples/transform/site
registry-transform run "$site/site.mapping.yaml" \
  --input "$site/input.json" --output "$out/site.json"
school=products/adapter/examples/transform/school
registry-transform run "$school/school.mapping.yaml" \
  --pack products/adapter/examples/pupil-consultation/pack.yaml \
  --input "$school/input.json" --output "$out/school.json"
```

Supply only authorised fields from a complete snapshot for the same
purpose and revision. The CLI cannot verify permissions, the requested
subject, a missing page or the clinic's permitted region.
The [example host](../../../../crates/registry-adapter-transform/examples/approved_snapshot.rs)
shows those checks separately. Run it with
`cargo run --locked -p registry-adapter-transform --example approved_snapshot`.
Keep the review identity and the identity of the source snapshot separate.

# Explore a municipal archive transfer

Use this starter to design a procedure for records an agency offers to the
city archives. The [installed service](packs/archive/service.yaml) describes
the event and three reads. Your office chooses the routes, time limits and
follow-up work.

From this directory, inspect the installation and its empty draft.

```sh
coordinatorctl author .
coordinatorctl --format json author . --draft
```

The transfer register uses the proposal reference. The appraisal service
needs only the lot and issue of a packet. Its contract allows a check every
15 minutes. The catalogue uses the same packet identifiers and the agency
from the event. None of these reads changes the archive or assigns a task.

When you [write examples](../journey-office/README.md#check-all-six-endings),
include both raw fields for `archive.offered` in each example's `events` map.
Predict the mapped fields separately in `start`. For example, use these
two entries alongside the example's ID, reads and expected ending.

```json
{
  "events": {
    "archive.offered": {
      "/subject/proposalReference": "transfer-17",
      "/data/agency": "agency-4"
    }
  },
  "start": {"transfer":"transfer-17","agency":"agency-4"}
}
```

Work on a copy. The [local selection](dependencies.yaml) pins the
[release manifest](packs/archive/pack.yaml), which pins the service file.
Review the publisher separately before relying on those files.

# Reviewed source on the Compose reference host

This overlay runs a review that reads its source live, on the reference host
in production posture. BReg holds the records. Casework reviews each proposed
correction and reads the record from BReg at the moment the reviewer looks,
with the reviewer's own BReg token. Casework holds no copy of the record.

The service is the
[`reviewed-evidence-journey`](../../../../products/breg/acceptance/reviewed-evidence-journey/)
acceptance project without Evidence. Its `service.yaml` names the roles. The
runner generates the issuer from that file with `rstack identity generate
thunderid`. Each role names `registry_principal`, the claim every BReg and
Casework profile in the project reads the principal from.

## How the reviewer's calls carry two tokens

A reviewer signs in once through Session. The sign-in fetches two tokens: one
for Casework (`urn:example:casework`) and one for BReg (the person audience,
`urn:example:registry`). The `review-tasks` module in [`session.yaml`](session.yaml)
has a `sourcePair`. For the Casework calls that need the source, the generated
gateway routes the call to Session's sender listener (`senderListener`,
`127.0.0.1:8122`). The sender adds `Registry-Source-Authorization` with the
BReg token and `Registry-Source-Profile: reviewer`, chosen by the sign-in kind,
and sends the call to Casework itself. No check response for a Casework call
carries the BReg token, and no browser ever does. Every other Casework call
takes the ordinary route with the Casework token only.

The `registry` module also admits the reviewer's sign-in, on the same person
audience, so a reviewer can read records in BReg. The check for those BReg calls
attaches that same BReg token as BReg's `Authorization`, as it does for any
module a sign-in may use. To keep the token out of every check response,
remove `reviewer` from that module's `signIns` and admit the reviewer kind to
no other module on the person audience: `sourceAudience` still makes the
sign-in fetch the token for the sender.

The sender reaches Casework at `http://127.0.0.1:8500/`, the edge's loopback
relay to Casework, under `peerTransport: controlled-loopback`. That setting
means every process that can bind or read that hop is trusted with reviewers'
tokens. Here those processes are the edge Envoy, the gateway Envoy and Session
in the edge namespace, and the products' relay Envoy at Casework's end of the
socket. The adopter's desk runs in the function host's namespace and cannot
reach that hop. On a host where Casework sits elsewhere, point `peer` at its
TLS ingress over `https` with a `caBundleRef` instead.

The administrator staffs the queue on a Casework module of its own,
`/casework-admin/`, so the source pair covers exactly the reviewer.

## What runs

| Service | Role |
|---|---|
| `breg` | The records register, at `/registry/` |
| `casework` | Review tasks, at `/casework/` for the reviewer and `/casework-admin/` for the administrator |
| `session` | Sign-in, the gateway's check and the sender |
| `desk` | One fixed page at `/review/`, `/operate/` and `/admin/` that Session signs people in to, in the function host's namespace |

BReg files each submitted proposal with Casework as the `registry-producer`
machine client. Casework reads a proposal's review status from BReg as the
`context-status` machine client. Casework's side of the relay logs, for each
call, the method, the path, the source profile and only the first character
of the source authorization, so the journey can check which calls carried the
pair without a token reaching a log.

## Run the journey

The runner needs Docker with Compose, Node.js 24, OpenSSL and jq. The artifact
directory holds Linux binaries for the container architecture: `rstack`,
`breg`, `bregctl`, `casework`, `caseworkctl` and `registry-session`, all
from the same source.

```bash
client="$PWD/clients/typescript"
npm --prefix "$client" ci --ignore-scripts --no-audit --no-fund
recipe="$PWD/deploy/examples/business-registration"
bash "$recipe/tests/run-reviewed-source.sh" /path/to/linux/binaries \
  "$client/node_modules/yaml/dist/index.js" /path/to/new/receipt.json
```

The journey runs these steps:

1. The administrator staffs the queue.
2. The operator files a record and proposes a status correction. BReg files
   the proposal with Casework.
3. The reviewer signs in, finds the task in the inbox and claims it.
4. The reviewer reads the context. It holds the status BReg has now and none
   of the fields outside the reviewer's BReg profile.
5. The reviewer approves.

It also checks:

- A sender call with its task identifier spelled another way (upper case)
  gets the session service's own 403, marked with
  `registry-session-answer: 1`, and never reaches Casework.
- A near miss that names no sender call (the context path with a trailing
  slash) takes the ordinary route, reads no source data, and reaches Casework
  without either source header.
- A write from another site on a sender route stops at the gateway's CSRF
  filter, unmarked.
- A body over `maximumRequestBytes` gets the sender's own 413, marked with
  `registry-session-answer: 1`.
- Every call Casework received carries both source headers with the
  `reviewer` profile when its method and path match a shape in
  `products/casework/contracts/source-pair-routes.json`, and neither header
  otherwise.
- No answer a browser received holds a token value in a header or the body.

Finally the runner scans the service logs and the BReg, Casework and Session
audit files for token values, and refuses a run where any of those products
wrote no audit file. It writes the receipt only after teardown
succeeds.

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

## How Casework reads live context

A reviewer signs in once. Session holds the reviewer's Casework and BReg
tokens. The `review-tasks` module in [session.yaml](session.yaml) declares
`sourceReads`, which binds the reviewer sign-in kind to BReg's `reviewer`
profile and its fixed upstream. The gateway sends only the Casework bearer
to Casework. The administrator staffs the queue through `/casework-admin/`.

In [casework-runtime.yaml](casework-runtime.yaml), `humanSourceReads` uses
`mode: session`. Casework sends the verified Casework bearer to
`http://127.0.0.1:8601/source/`. Its namespace's loopback relay connects to
the gateway's Unix review socket. Only the gateway and this relay mount
the socket directory. The internal listener runs the review check on the
gateway's own loopback, finds the live session, checks the read path and
profile, and forwards the request to BReg with the BReg bearer. Session
journals successful swaps and refusals without logging tokens or queries.

Casework's service-identity reads keep using the binding's direct BReg
`baseUrl`. The desk has no route to either product or the review relay.

## What runs

| Service | Role |
|---|---|
| `breg` | The records register, at `/registry/` |
| `casework` | Review tasks, at `/casework/` for the reviewer and `/casework-admin/` for the administrator |
| `session` | Sign-in, the gateway checks and the review-door token lookup |
| `desk` | One fixed page at `/review/`, `/operate/` and `/admin/` that Session signs people in to, in the function host's namespace |

BReg files each submitted proposal with Casework as the `registry-producer`
machine client. Casework reads a proposal's review status from BReg as the
`context-status` machine client. The relay records which authorization
headers were present at Casework without recording any token value.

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

- A path outside Casework's context route discloses no source data, and an
  off-origin write stops at the gateway.
- Casework receives its own authorization header without either source
  header. The Session journal records successful BReg reads at the review door.
- The desk cannot reach the review door. The products' namespace reaches
  its review relay and cannot reach the functions door or the review check.
- At the review door, a live reviewer can read their allowed proposal
  context. An out-of-list path and a missing bearer are refused. An unindexed
  bearer receives `401 session.expired`.
- No browser answer holds a token value in a header or the body.

Finally the runner scans the service logs and the BReg, Casework and Session
audit files for token values, and refuses a run where any of those products
wrote no audit file. It writes the receipt only after teardown
succeeds.

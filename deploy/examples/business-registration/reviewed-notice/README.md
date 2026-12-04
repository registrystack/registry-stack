# Reviewed notice on the Compose reference host

This overlay runs the reviewed-notice service on the reference host in
production posture: BReg holds the applications, Casework the review,
Coordinator the workflow and Messaging the notice. They share the private
upstream namespace behind the same edge, gateway, Session and ThunderID as
the business-registration recipe, with verified TLS to PostgreSQL and every
secret read from an owner-only file. The desk page and the intake backend
stand in for the institution's own code, so they run in the function host's
namespace instead, which reaches BReg and Coordinator only through relays.

The service is
[`products/coordinator/examples/reviewed-notice-service`](../../../../products/coordinator/examples/reviewed-notice-service/).
Its `service.yaml` names the roles. The runner generates the issuer from that
file with `rstack identity generate thunderid`, so the reviewer, the queue
administrator and the four machine clients exist because the service declares
them, not because the recipe lists them.

## What runs

| Service | Role |
|---|---|
| `breg` | The applications register, at `/registry/applications/` |
| `casework` | Review tasks, at `/casework/` |
| `coordinator` | The `reviewed-notice` workflow, private only |
| `messaging` | Notice delivery, private only |
| `mail-relay` | A Mailpit sink on the namespace's loopback, standing in for the institution's relay |
| `desk` | One fixed page at `/review/` and `/admin/` that Session signs people in to, in the function host's namespace |
| `intake` (setup) | The institution's intake backend, in the function host's namespace: files an application and starts its run |

Only `edge` publishes ports, on `127.0.0.1` at `REFERENCE_APP_PORT` (default
8443) and `REFERENCE_ISSUER_PORT` (default 9443). Product admin tools run only
under the `setup` profile, and serving containers see only their runtime
secrets.

## Run the journey

The runner needs Docker with Compose, Node.js 24, OpenSSL and jq. Every
Registry Stack tool runs as a Linux executable inside the pinned Ubuntu image,
so the artifact directory holds Linux binaries for the container architecture:
`rstack`, `breg`, `bregctl`, `casework`, `caseworkctl`, `coordinator`,
`coordinatorctl`, `messaging`, `messagingctl` and `registry-session`. On a
Linux host the runner uses `sudo -n` to hand input files to the PostgreSQL and
ThunderID users; OrbStack does not need it.

```bash
client="$PWD/clients/typescript"
npm --prefix "$client" ci --ignore-scripts --no-audit --no-fund
recipe="$PWD/deploy/examples/business-registration"
bash "$recipe/tests/run-reviewed-notice.sh" /path/to/linux/binaries \
  "$client/node_modules/yaml/dist/index.js" "$PWD/reviewed-notice-receipt.json"
```

Set `REFERENCE_APP_PORT` and `REFERENCE_ISSUER_PORT` when another stack holds
the defaults. `REFERENCE_EXTRA_COMPOSE_FILE` adds one host-only Compose file,
for example explicit network subnets on a host whose Docker address pools are
exhausted.

The journey checks, in order:

1. Plain HTTP on the app port gets no HTTP answer, and an anonymous module call
   is refused with `session.expired`.
2. The queue administrator signs in through Session and ThunderID and staffs
   the queue with the reviewer's generated subject.
3. The intake backend gets its own token, files an application, and starts
   the run twice with one idempotency key; both answers name the same run,
   which waits at `await-review`.
4. The reviewer signs in, is refused on the administrator route (HTTP 403),
   reads the application without its address, then claims and approves the
   task through the gateway.
5. Casework's signed completion wakes the run, which rereads BReg and asks
   Messaging for the notice. The run finishes `notice-accepted` and the sink
   holds exactly one message, to the address on record.
6. Service logs and every product's audit file carry no bearer token.
7. The instance is backed up while stopped, destroyed and restored with the
   [base recipe's commands](../README.md#back-up-and-restore-the-instance).
   The issuer keeps its signing keys, BReg its activation ledger and the run
   its state, and the restored instance files one more application.

The runner writes the receipt only after Compose removed every container,
volume and network of its project. On a failure it keeps its scratch directory
for diagnosis and prints its path. Keep that directory private because it holds
the disposable credentials and TLS keys.

## What the runner sets at deploy time

The service projects stay deployment-neutral. The runner fills in what only
the deployment knows:

- Casework's trusted producer takes the issuer and the review-producer subject
  from the identity receipt, and Coordinator's intake profile takes the intake
  client's subject.
- The workflow's review policy binding takes the digest `caseworkctl check`
  reports for that exact Casework project, trusted producer included, and the
  Coordinator runtime pins the resulting package digest.

## Coordinator reads BReg on its public path

BReg names its public path in each record's profile link, and the BReg client
Coordinator uses refuses a link whose path differs from its own base path.
BReg serves at `/registry/applications/` behind the gateway, so a loopback
listener in `upstreams` serves the same path on the private namespace at
`127.0.0.1:8110` and Coordinator's `applications` connection points there.

## Not covered

- Upgrade of this composition. Each product's operate page covers its own;
  no runner rehearses them together here.
- A staff application. The desk page proves sign-in only; the journey calls
  the Casework API through the gateway as a browser would.
- The workflow's other branches (changed application, withdrawn notice
  permission, rejection and review timeout).

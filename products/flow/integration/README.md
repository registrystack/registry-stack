# Local integration tests

Run as a regular user with Rust from the workspace toolchain, PostgreSQL 17
with PostGIS, OpenSSL, Python 3.12 with PyYAML, PyJWT with its cryptography extra, psycopg 3, and pdftotext.
Point FLOW_PG_BIN to the directory containing initdb and pg_ctl. The Registry
runtime must be able to verify ownership of all parent directories.

```sh
cd products/flow/integration
./build.sh
python3 -m unittest discover -v
python3 smoke.py move
python3 smoke.py submission
python3 smoke.py certificate
python3 smoke.py permits
python3 smoke.py offices
python3 smoke.py documents
python3 smoke.py documents --reviews --delivery
```

Each smoke run starts its own TLS database and local rstack dev services,
uses explicit synthetic people, probes actual HTTP endpoints, and stops its
run. The move check starts BReg. The certificate check exercises the pinned Casework review policy on its own.
The documents check starts Casework, Render,
Documents and Messaging with the development SMS gateway. To exercise the
certificate and notification owner APIs directly, add `--delivery` to the
documents command. Add `--reviews` to exercise Casework approval and refusal using separate
reviewer and producer credentials. Use `--bin-dir DIR` to point to a matching set of built
product executables.

These checks establish service readiness and owner behavior. They do not
establish admission, orchestration or execution by a Flow worker. All data,
test credentials and receivers are local to the test. No production service
URL or existing database is needed.

The move and submission checks require the native residents and
conditional-documents projects, including their committed URL hooks. The
loopback listener checks Standard Webhooks signatures and drops the first
reply to provoke a real retry. It prints only the synthetic event contract.
Use the same checkout for the product projects and the binaries.

## Hosted journeys

Use binaries from one candidate with the same service projects. The host uses
its own temporary TLS database. Each invocation builds the local package,
checks the installation, rejects a changed export and a wrong plan digest,
migrates, activates, serves on loopback, runs the exercise and shuts down.
All provider exports in these tests are synthetic fixtures. The permit
exercise requires the pinned untimed example and both exact provider files.
To require an additional package pin pass `--expected-digest sha256:...`.
Use `--flow-bin-dir DIR` for separate Flow binaries.

```sh
python3 hosted.py move
python3 hosted.py submission
python3 hosted.py move --replay
python3 hosted.py submission --replay
python3 hosted.py permits
python3 hosted.py offices
python3 hosted.py offices --review-recovery
```

The default path configures the native URL hook to call Flow directly.
For a record event, the test reads only the event ID, pseudonymous subject
reference and revision from the disposable BReg outbox in a read-only TLS
transaction. It looks up that exact reference as a Flow operator. For a
proposal it uses the proposal link. Both paths compare HTTP and CLI receipts.
The move exercise loses the recipient response after commit and checks one
row and the exact acknowledgement through the recipient API.

The replay variant captures real signed deliveries instead. It refuses a
modified body, resends the original and redelivered bytes, and checks one
admission receipt. The terminal receipt is separate.

The untimed permit exercise uses distinct submission, inspection, review and
issue credentials. It checks both fee bands, missing and unlisted levels,
and public refusal reasons at 129 ASCII characters and 500 four-byte scalars.
It reads each decision back as the producer and compares the register with
the original approval IDs and the authorised Flow output. The status-only
credential must not see the output.

The offices exercise uses one register read and one Casework connection.
It asks Public Places once and Fire twice with identical Fire policies,
deadlines and answers. It checks the venue and date disclosure, the officer's
combined display and the exact selected request, result and submission
references. The worker must commit one permit for 240 people and stop before
issuance for 500 when the approved capacity is 240.
With `--review-recovery`, every Casework creation reply is lost. Each
lookup must recover its own acceptance using the original key and digest.

The harness separately sends the committed creation fields to Render and
verifies the PDF text and the authorised download through Documents. These
are direct owner probes. Neither product is a connection in this Flow package.

## Certificates

Run `python3 hosted.py documents` to drive the certificate package through
the machine start endpoint, Casework, Render, Documents and Messaging.
It requires the checked example and provider exports. Only the authenticated
intake identity and an exact application, recipient and contact tuple may
start work with an owner. The test uses the same synthetic phone for two
people to check that it cannot substitute for identity.

The standard development Documents instance disables content checks.
This exercise runs a separate Documents instance using its package and
issuer with freshly provisioned database roles. A local HTTP test verifier
checks the PDF digest, type and extracted text. It approves the expected
synthetic certificate and rejects a marked test certificate. The Documents
worker records both verdicts. This is a test of delivery and verification
handling, with no claim about production scanning.

The checks require the exact 48-hour grant, authorised download, denial
for another reader, revocation and exact text in the local SMS gateway.
The refusal must leave the store unchanged. Rejection by the verifier must
create neither a grant nor a message.

Run `python3 hosted.py documents --review-recovery` to drop each successful
Casework creation reply. Delivery, refusal and verifier rejection must each
finish with one original task. The test compares the result, the bodyless
lookup using the original key and digest, and the saved Flow receipt with
the original Casework acceptance. Use the standard run above as the control.

## Permit recovery

Use `python3 hosted.py permits --recovery` for the untimed withdrawal races.
An early withdrawal must close the active Casework review and leave the
permit register empty. The second run lets the real issuance commit, drops
the response, and withholds the first successful receipt lookup until the
worker times out. Only this test enables the withdrawal scope. It checks
that the ordinary status credential is refused.

The test observes the protected retry phase using a read-only TLS query
on the disposable Flow database. It races withdrawal there, then checks
the real receipt, original operation key, recorded decision and the single
issued permit. It requires a fresh receipt lookup without another issuance.

## Permit templates

Run `python3 publication.py` to check both permit document types with the
Render CLI and read their PDFs with `pdftotext`. It also checks rejection
of extra contact data, excess capacity and overlong conditions. This test
exercises the templates in isolation. It does not issue or deliver a permit.

## Timed permits

Run `python3 hosted.py permits --timed` to exercise the same six outcomes
with the separate 720-hour package. It requires the Casework expiry
capability, the correct provider export and an authenticated acceptance
with exactly that interval. An early attempt to settle must stay pending.
After the decision, repeating settlement must preserve the result, subject,
policy, request and original submission digest. This test completes the
decisions before the deadline. It does not demonstrate expiry.

For an outage and late decision on Linux, use the trusted `libfaketime.so.1`
from the distribution package. Pass its absolute path explicitly.

```sh
python3 hosted.py permits --timed --expiry-clock /usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1
```

The clock library is loaded only when starting the disposable owner
PostgreSQL cluster. Flow and its database, product clients and the machine
keep their ordinary clocks. The test stops Flow after a pending review,
advances the owner cluster clock by 30 days and one second, and attempts
a late decision. It requires a matching authenticated Casework expiry
before restarting Flow. The timed route must end without a permit. No
deadline, history or owner record is edited by the test.

## Lost review creation response

Use `python3 hosted.py permits --review-recovery` with an installation
supporting read-only recovery of a review admission. Add `--timed` for the
720-hour variant. The test drops the real creation reply before the host
sees the request ID. The officer decides the task through Casework.
Recovery must use a bodyless acceptance GET with the original operation
key and digest, match that exact subject, policy and submission digest and
issue one permit against the original result. Another creation attempt
fails the check even if the owner deduplicates it. A host that remains
uncertain cannot pass this exercise.

The next submission is withdrawn through the register while the original
review is pending. The exercise loses the first Casework cancellation reply.
Recovery must confirm the same cancellation, preserve the original deadline
and finish at the process end `withdrawn` without issuing a permit. This
path uses the existing register read and producer grant. It does not submit
a Flow operator command.

Use the reviewed permit exports and process together. A withdrawal must be
the next revision of the same submitted application, with unchanged facts
and matching signed predecessor evidence. A gap or a mismatch needs
investigation. The `--recovery` exercise also retries a stale register
withdrawal while a committed permit receipt is in flight.

Add `--delayed-wake` to the expiry command to check the other outcome.
The officer releases the original task while Flow is stopped. A relief
officer claims it. The former officer's stale decision must fail. The
relief officer approves on time, then the owner database clock advances
past the deadline. Settlement must retain that exact approval and the
restarted worker must issue one permit bound to its receipt.

Add `--recover-overdue` to the expiry command to hold the outage past
the reported check time and the installation's maximum delay. This mode
requires a visible interrupted run and an operator reconciliation. It
rejects the command with the ordinary status credential, then submits
and repeats the same command using a separate reconciliation credential.
A successful automatic wake cannot pass this specific recovery check.

## Blank authoring catalogue

Use `python3 catalogue.py --flow-bin-dir DIR` to obtain the filtered
`flow-host catalogue` JSON for the five local permit resources. The
fixture binds the `request` hook, service profiles and reviewed export
digests independently of any process. It checks the exact fields, five
changed exports and a missing issuer profile before emitting the host's
original stdout. It does not create a workflow, connect to remote services,
start the host or authorise activation. Keep installation files separate
from the editor.

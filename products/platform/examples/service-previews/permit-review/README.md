# Apply for a reviewed permit

This preview runs one permit application through BReg, Casework and Coordinator. The applicant
submits it to BReg and starts a Coordinator run that names only the
application. The Coordinator reads the application under its own BReg
profile, asks Casework to review the content it read, and waits. An officer
reads that content in Casework, claims the task and approves it. The run then
asks the `assess-permit` service function for an assessment and records the
decision in BReg.

Start it using the [preview instructions](../README.md). It also needs
`casework`, `caseworkctl`, `coordinator` and `coordinatorctl` from the same
release. Open the `Application` address printed by `rstack dev start`.
Choose one of the synthetic people:

- The applicant submits an application, starts the run and follows it.
- The officer lists the queue with the content under review, claims a
  task, approves it, and reads an application from the register.
- The neighbour is a second applicant, whose application the startup
  journey submits. It cannot follow the applicant's run.

While signed in as the applicant, enter a task ID in **Decide a review task**.
Casework refuses that decision with 403, because the applicant's Casework
profile may ask for a review but never decide one.

Open the same address in a private window to sign in as another person.

## What the applicant controls

The applicant chooses which application a run names, and nothing else. The
Coordinator reads that application itself. The review subject, the content the
officer sees, the assessment input and the decision all come from that read.
A run that names another applicant's application reviews and decides that
application as stored, never content the applicant supplied. A deployment's
starting service also checks that the applicant owns the application it names
before it starts the run. This preview leaves that check out.

The decision Actions take the activity and site the Coordinator read and guard
them, with the submitted status, in the same write. A BReg target-condition
token would pin the exact revision, but the token is opaque and only BReg can
issue it, so the Coordinator cannot derive one from its read. The content guard
binds the decision to the reviewed content instead: no profile can change an
application's activity or site, and a decided application is no longer
submitted.

Casework requires a sha256 digest of the review subject, and Coordinator
Transforms cannot hash. The `digest-application` service function hashes the
content the Coordinator read, and the Coordinator calls it before it asks for
the review.

## Files

- [service.yaml](service.yaml) names the products, the page, the two functions
  and each role's access profiles.
- [The BReg project](project/registry.yaml) defines the application Record,
  the applicant's submission Action and the two decision Actions that only the
  Coordinator's profile may invoke. The applicant reads no application. Its
  [native journeys](project/tests/journeys.yaml) show a decision refused for
  other content and refused once decided.
- [The Casework project](casework/casework.yaml) defines the review policy,
  the officers' queue and the Coordinator as its one trusted producer. Casework
  requires a profile that acts as supervisor, so `permit-supervisor` exists
  although no person in this preview holds it.
- [The Coordinator project](coordinator/workflow.yaml) reads the application,
  digests it, asks for the review, waits for its result, assesses the approved
  content and records the decision. Its [fixtures](coordinator/fixtures) cover
  the approved and refused paths and an application already decided.
- [The assessment function](functions/assess-permit/index.ts) and [the digest
  function](functions/digest-application/index.ts) hold no registry
  credential. Each answers only from the content the Coordinator sends.
- [dev.yaml](dev.yaml) declares the synthetic people, binds the Coordinator's
  Casework and BReg connections to run-local machine identities and lists each
  actor's preview routes.
- [The startup journeys](dev-journeys.yaml) staff the officers' queue and submit
  the neighbour's application.
- [The page code](web/src/page.ts) reads who is signed in from `/session/me`
  and shows the controls for that person.

A waiting run survives `rstack dev stop` and `rstack dev start`, because the
project keeps its data and its loopback addresses. To start again without earlier
runs, use `rstack dev start . --clean`.

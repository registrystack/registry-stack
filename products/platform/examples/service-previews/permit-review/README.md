# Apply for a reviewed permit

This preview runs one permit application through four products. The applicant
submits it to BReg and starts a Coordinator run. The run asks Casework for a
review and waits. An officer approves it in Casework. The run then records an
assessment from the `assess-permit` service function and records the decision
in BReg under the Coordinator's own BReg profile.

Start it using the [preview instructions](../README.md). It also needs
`casework`, `caseworkctl`, `coordinator` and `coordinatorctl` from the same
release. `rstack dev start` prints one URL per actor. Every URL serves the same
built page, and each origin acts for one synthetic person:

- the applicant's origin submits an application, starts the run and follows it;
- the officer's origin lists the queue, claims a task and approves it.

From the applicant's origin, enter a task ID in **Decide a review task**.
Casework refuses that decision with 403, because the applicant's Casework
profile may ask for a review but never decide one.

Serving each actor from its own origin is a development substitution for a
real sign-in. A deployment serves one origin and signs each person in.

- [service.yaml](service.yaml) names the products, the page, the function and
  each role's access profiles.
- [The BReg project](project/registry.yaml) defines the application Record,
  the applicant's submission Action and the two decision Actions that only the
  Coordinator's profile may invoke.
- [The Casework project](casework/casework.yaml) defines the review policy,
  the officers' queue and the Coordinator as its one trusted producer.
- [The Coordinator project](coordinator/workflow.yaml) asks for the review,
  waits for its result, records the assessment and then the decision. Its
  [fixtures](coordinator/fixtures) cover the approved and refused paths.
- [The assessment function](functions/assess-permit/index.ts) returns advice
  from the application's activity and site. It holds no registry credential.
- [dev.yaml](dev.yaml) declares the synthetic people, binds the Coordinator's
  Casework and BReg connections to run-local machine identities and lists each
  actor's preview routes.
- [The startup journey](dev-journeys.yaml) staffs the officers' queue.
- [The page code](web/src/page.ts) asks its origin which actor it serves and
  shows that actor's controls.

A waiting run does not survive a restart of `rstack dev`, because the restarted
Casework has a new origin. Stop the preview with `--clean` and start again.

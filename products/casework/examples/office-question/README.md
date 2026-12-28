# A general policy for questions to an office

A procedure asks an office a question, here whether a public place is free for
a small event. The request carries the question as its `title`, the facts and
instructions as submitted context, and the answers to choose from as
`resultConstraints` on `result`. One policy therefore serves every question.

```json
{"result": {"oneOf": [
  {"const": "free", "title": "The place is free"},
  {"const": "taken", "title": "Another event takes the whole place"}
]}}
```

Copy this project and change what is yours:

- the labels of the policy, stage, queue, team and outcomes. Keep the part of
  an outcome label that says a reason can be read outside the office;
- the facts and their titles in `schemas/office-question.schema.json`;
- the retention days, and clocks if you add them;
- the staffing: access profiles, queue, team, and the number of approvals;
- the issuer, subject and source namespaces of the producer.

Keep the following parts of the contract if your procedure uses the example
answers and display schema.

- the outcomes `done` and `could-not-do`. `done` needs a result and allows a
  public reason. `could-not-do` needs a public reason. The office that runs
  the procedure reads the public reason, and so does anyone to whom the
  procedure shows it. A private reason is optional for both, and never leaves
  Casework;
- the one result field `result`, as text;
- `instructions` in the display schema, and no required field there.

To change the outcomes, write another policy with an id of its own. An open
request keeps the policy version it was accepted under.

Several procedures can use this policy for the same event. Each request then
names its procedure, step and round in `work`, so that one never closes or
resumes the request of another.

Run the offline authoring checks from the repository root:

```sh
caseworkctl check products/casework/examples/office-question
caseworkctl explain products/casework/examples/office-question
caseworkctl test products/casework/examples/office-question
```

`test` checks the synthetic context, the queue and the outcomes. It makes no
decision and does not check a deployed service.

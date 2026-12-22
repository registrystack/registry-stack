# Reviewed notice service

The [reviewed-notice workflow](../reviewed-notice/) as a deployable service:
`service.yaml` names the products and the roles, and each product keeps its
own project beside it.

| Path | Product | Holds |
|---|---|---|
| `breg/` | BReg | The `applications` register and its schema test journey |
| `casework/` | Casework | The `application-review` policy, queue and team |
| `../reviewed-notice/` | Coordinator | The workflow, unchanged |
| `messaging/` | Messaging | The `application-approved` template and the `case-notices` access profile |

The roles are `reviewer` and `review-administrator` for people, and
`intake`, `operations`, `application-reader`, `review-producer` and
`notice-sender` for machine clients. `operations` sees the work a stopped run
leaves for the review office. Coordinator refuses the workflow when no
operator can see that work. `rstack identity generate thunderid` reads this file beside a
deployment's identity file and creates exactly those people's applications and
machine clients.

`casework/casework.yaml` carries placeholder values for the trusted producer's
issuer and subject. A deployment sets both from its identity receipt, then
binds the workflow to the review policy digest `caseworkctl check` reports for
the resulting project. The
[Compose reference host](../../../../deploy/examples/business-registration/reviewed-notice/)
does both and runs the service end to end in production posture.

The BReg access profiles use `rowBoundaries: unrestricted`, which `bregctl
check` reports as a warning: every caller in a profile reads every
application. Narrow them before you hold real applications.

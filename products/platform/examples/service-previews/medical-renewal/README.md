# Renew a medical licence

Start this project using the [preview instructions](../README.md). Open the
`Application` address and sign in as the holder. Review the synthetic medical licence and select
**Renew licence**. The confirmation reads the updated expiry of 30 June 2028
from BReg.

The holder reviews the licence before submitting the form. A service function
then prepares the renewal and asks BReg to run the Action under the holder's
authority. The renewal fits in one request. If your renewal procedure must
wait for someone else to decide or has steps that someone needs to review,
put those steps in a Coordinator flow.

- [service.yaml](service.yaml) names the register, frontend and function.
- [The BReg project](project/registry.yaml) defines the records, Action and
  access profiles. [The startup journey](dev-journeys.yaml) issues the licence
  through BReg before the browser opens.
- [dev.yaml](dev.yaml) selects the synthetic holder and permits licence reads,
  the Action's target-conditions check and the renewal function.
- [The renewal service function](functions/renew/index.ts) receives a typed BReg
  client for the request. Its [handler](functions/renew/renew.ts) checks the
  request and carries the reviewed revision and the same attempt key through a
  retry.
- [The page code](web/src/page.ts) presents the review and confirmation and
  keeps the attempt key for a retry.

# Register a business

Start this project using the [preview instructions](../README.md) and open the
preview as the registrar. Enter a synthetic business name and registration
number such as `BR-BROWSER-2026-001` and select **Register business**. The
confirmation reads the new business Record from BReg.

The form check and registration fit in one request. A service function
prepares the input and asks BReg to run the registration Action under the
registrar's authority. The function holds no authority of its own. If your
registration procedure must wait for an officer's decision or has steps that
someone needs to review, put those steps in a Coordinator flow.

- [service.yaml](service.yaml) names the register, frontend and function.
- [The BReg project](project/registry.yaml) defines the Record, unique
  registration number, Action and registrar access profile.
- [The startup journey](dev-journeys.yaml) seeds a separate business through
  the same Action.
- [dev.yaml](dev.yaml) gives the synthetic registrar and business claimant
  separate preview origins. The claimant origin admits the claim function
  and can read a business through an active claim membership. The page form
  exercises registrar registration.
- [The registration service function](functions/register-business/index.ts)
  receives a typed BReg client for the request.
- [The page code](web/src/page.ts) calls the function and reads the created
  Record with the generated client.

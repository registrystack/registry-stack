# Invite a delegate

Start this project using the [preview instructions](../README.md). The startup
journey registers `Example resident` and links the `resident` account to that
party. Open the printed `Application` address and sign in as `registrar`,
`resident` and `delegate` in separate browser profiles, because private windows
can share cookies.

Use the `registrar` session to look up the party's Record ID. In the `resident`
session, choose **Resident** under **Issue as**, enter the party UUID and
mandate end time, and select **Issue invitation**. Pass the 16-character code
privately to the delegate and select **Clear code**. In the `delegate` session,
enter the code and select **Redeem invitation** to create the delegation and
read the party's Record. Ending a delegation has no page control. Run
`end-delegation` against BReg under the `resident` profile from the signed-in
browser session, as shown in the guide.

Two service functions handle code issuance and redemption. `issue-invitation`
runs under the caller's authority (`asCaller`), draws an 80-bit random code,
sends its SHA-256 digest instead of the plaintext code alongside the party, the
caller's verified subject, `validDays` and `mandateUntil` to BReg, and returns
the code once. `redeem-invitation` runs under the dedicated
`redeem-service` Session role (`asService`, BReg profile `delegation-redeemer`)
with no caller authority. It refuses callers other than a signed-in page person,
refuses the issuer and any holder of the party's `person-account` with one
uniform refusal after a 500 ms floor, and invokes `redeem-delegation-invitation`
with the caller's verified subject. BReg enforces one-use redemption,
day-precision expiry in `UTC`, at most one active delegation per party and
delegate, and row-bounded reads and revocation. The checks that refuse the
issuer and the party's account holder live in the redeem function rather than
BReg, and in `rstack dev` each synthetic person acts under one profile.

- [service.yaml](service.yaml) names the BReg register, frontend, both
  functions (admitting any signed-in page caller) and the four roles. The
  `resident` and `delegate` roles are for `rstack dev`. See the guide before
  adapting this file for a deployment.
- [The BReg project](project/registry.yaml) defines `person`, `person-account`,
  `delegation` and `delegation-invitation`, the four Actions and the four
  access profiles. Its [issue plan](project/plans/issue-delegation-invitation.rhai)
  bounds `valid-days` to 1 through 30 and computes `redeemable-until` from
  BReg's clock. Its [native journeys](project/tests/journeys.yaml) check
  registrar issuance and refuse a spoofed issuer using the preview people.
- [The startup journey](dev-journeys.yaml) registers `Example resident` and
  links `synthetic-resident` to their `person-account`.
- [dev.yaml](dev.yaml) defines the synthetic `resident`, `delegate` and
  `registrar` people and lists the preview BReg routes each actor may call.
- [The issue function](functions/issue-invitation/index.ts) and its
  [handler](functions/issue-invitation/issue.ts) generate the code and invoke
  `issue-delegation-invitation` as the caller.
- [The redeem function](functions/redeem-invitation/index.ts) and its
  [handler](functions/redeem-invitation/redeem.ts) verify the page caller,
  check self-redemption and account ownership, and invoke
  `redeem-delegation-invitation` as the service.
- [The page code](web/src/page.ts) calls both functions, clears the shown code
  on request or page hide, and reads the party's Record under the `delegate`
  profile after redemption.

For the full walkthrough, withdrawal, recovery, deployment behind an external
sign-in and current limits, use the [delegate invitation how-to](../../../../../docs/site/src/content/docs/configure/breg-delegate-invitation.mdx).

# Submit a permit application

Start the [service preview](../README.md) with BReg, Casework and their
command-line tools from the same release. Open the **Application** address
printed by `rstack dev start`. All people and applications here are synthetic.

1. Sign in as the applicant. Submit an activity and site and copy the
   application ID. If the reply is lost, retry the same details on the same
   page. The page reuses the submission key.
2. Open the same address in a private window and sign in as the officer.
   Enter the ID under **Read an application**. BReg shows the submitted
   details and status for applications in the officer's office. The startup
   journey also submits a second application as the neighbour.
3. Choose **Show tasks** to check the separate Casework queue. It starts
   empty. The review policy trusts an external producer. This preview gives
   nobody its credentials or profile, so submitting an application creates
   no review task and no decision can be written to the register.

The applicant can also try **Decide a review task** with a sample task ID.
Casework refuses the applicant's request with HTTP 403.

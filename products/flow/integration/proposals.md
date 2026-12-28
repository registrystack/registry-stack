# Ask the licensing office about a Proposal

Run `flow test products/flow/examples/proposal-enquiry` from the repository root.
The three examples cover both findings and an office unable to inspect. Use
`products/flow/integration/hosted.py proposal-enquiry` with the development
binaries and a disposable PostgreSQL cluster to check the live grants,
signed hook deliveries and staff decisions.

## Configure the source

1. Give the worker a service-only Proposal Get grant. Expose the proposed
   licence reference and expiry. Set the Proposal's subject to the human
   subject field of the referenced licence. Every Start and Submit profile
   must be a human under the same principal claim. Give Submit only to the
   owner filing for themselves.
2. On the service Get grant set `verifyOwner` with the expected HTTPS issuer
   and principal claim. Match the Record Get permission and row restrictions.
   Authorize its four system-written fields for the identity check. The
   submitted Proposal reports a positive match and the frozen target revision.
   It contains no copy of the human identity.
3. Give the ordinary read profile access to registration number, current
   expiry, business link, business name and the named inspection relationship.
   Keep the inspection pages in protected evidence. Bound each page to two
   rows and the operation to two pages, three items and 32 KiB.
4. Bind the exact BReg registry and Action revisions. Subscribe only to the
   owner's signed `proposal.submitted` hook for `renew`. Pin the Casework
   producer and the `premises_inspection` policy. In this example a grant
   cannot apply the proposed renewal on behalf of Flow.

In the installation, each operation variant selects its read with
`register.proposal.request.type`. Use `current` for the active Proposal and
`retained` for a specific submission. The inspection list uses
`register.collection.request.type` set to `relationship`.

The active Proposal revision is the workflow fence. A submission gets its own
version and effect digest. The licence keeps its own Record revision. The
original filing time and the first verified initiator accompany the Casework
request. The office receives the submitted display, including the proposed
expiry, and may return a dated finding or indicate it cannot inspect. No
approval or automatic application is configured.

The hosted fixture changes a business visit date to make a pending application
stale. The clerk sees the refusal and explicitly rebases and submits again.
A second Proposal then references the same unchanged licence. Replaying a signed
delivery retrieves its original Flow receipt. Each new filing has a separate
office request. The fixture checks the exact linked inspections, excludes a
fourth unrelated row and checks the licence independently after every result.

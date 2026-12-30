# Verify a renewal and two distinct releases

The [issuance project](../examples/issuance/) starts from a signed BReg filing. One Casework approval authorizes a guarded renewal. The service reads the **record id and revision returned together by that commit** through a dedicated revision profile. It never uses the filing revision as proof of the renewal.

The clerk supplies a holder and a pre-registered mandate reference. Both are part of the approval subject. The mandate names a relationship in protected, separately pinned directories scoped to the register source, object type, process and recipient selector. It grants no contact rights on its own. The historical projection contains only that reference, the holder, registration number, current expiry and authoritative issue time. Phone numbers stay out of BReg, Casework, the Flow variables, the PDFs and grant directories.

| Step | Authority and evidence |
| --- | --- |
| Read issued licence | The guarded action sets the previously empty issue time from BReg request time. The mapping declares `requiredOutputs: [issuedAt]` on this projection. Missing time must stop both renders. |
| Render letter and licence | Both Document Generation requests carry the full confirmed timestamp. Document Generation displays UTC seconds in the PDFs. The licence additionally receives the confirmed expiry. Document Generation uses the lowercase template id `licence-pdf`. The Flow result publishes its stored document as `licencePdf`. |
| Store both PDFs | Two independent Documents policies limit content to PDFs. Content verification and authorized downloads check each copy against its Document Generation digest. |
| Release the letter | The representative alone receives 12 hours of access. Their entry has no contact details. |
| Release the licence | The applicant alone receives 48 hours of access. Each recipient must get HTTP 404 when requesting the other's version. |
| Notify the applicant | The reporting SMS selects the applicant's grant and exact document. A separate contact entry must match the granted recipient and mandate. The test uses a local gateway and never sends an external SMS. |

The letter policy has 24 hours of cleanup grace and the licence policy has 168 hours. Cleanup grace applies after an eligible cleanup event. Grant expiry and notification failure leave both verified versions in custody. The test checks retained, ready versions at the end of the run and makes no assertion about future erasure.

## Run locally

Use the integration environment from this directory, including the owner and Flow binaries, local PostgreSQL tools, Python dependencies and `pdftotext`. Set `FLOW_BIN_DIR` to the directory containing the binaries and `FLOW_PG_BIN` to the PostgreSQL bin directory. Use a private local temporary directory and normal Python assertions. From `products/flow/integration` run

```sh
python3 -m unittest -v test_issuance_runs test_delivery_runs test_verifier
"$FLOW_BIN_DIR/flow" test ../examples/issuance --format json
python3 issuance_runs.py --bin-dir "$FLOW_BIN_DIR"
python3 issuance_runs.py --bin-dir "$FLOW_BIN_DIR" --loss
for outcome in failed no-contact wrong-source wrong-recipient missing-time wrong-policy notice-issuer-missing
do
  python3 issuance_runs.py --bin-dir "$FLOW_BIN_DIR" --scenario "$outcome" || exit 1
done
```

The first two commands are authoring checks. The remaining commands install, plan, apply and start a real loopback Flow host and owners on disposable databases. A separate Flow build can be specified with `--flow-bin-dir`. Pass `--expected-digest sha256:…` to reject a package other than the reviewed build. The missing-time case uses a second native register whose guarded action deliberately leaves the timestamp unpopulated, so its project digest differs.

The ordinary path uses direct signed webhook delivery. The loss path captures the real signed event, loses its first acknowledgement, checks tampering is refused and verifies repeated deliveries share an admission. It drops the first successful grant response, stops Flow, checks the representative's grant with Documents, then restarts against the same database. The test replays the original signed delivery, checks the grant receipt against the original key and request digest and counts successful mutations. The observer retains no tokens, message bodies or PDFs.

The failed delivery path uses a signed failure report from a disposable gateway. The no-contact case supplies a valid contact only for another mandate. Wrong source and wrong recipient each change one contact authority dimension. All three must stop without a message. The tests also reject changes to the effect, grant role, access check and contact source before activation. Documents discloses a frozen policy digest in the reservation receipt. A mismatch must leave the reservation empty, before any upload, grant or send.

In the notice-issuer-missing case the applicant signs in at an outside provider. The grant's list names that issuer and the notice's list does not. `plan` reports the row. The run gives access to both documents and then waits with `recipient-sign-in-issuer-missing`, without a message. The test writes a corrected list beside the old one, applies it with the earlier installation as prior, and reconciles. Then one message leaves and each document still has one grant. Somebody at home with the same subject gets HTTP 404.

## Archive an existing signed report

```sh
python3 issuance_archive.py --bin-dir "$FLOW_BIN_DIR"
```

This separate journey extends a private copy of the signed renewal project. Two reviewers settle two distinct PDF attachments. If the file store reports temporary unavailability, the test retries the identical reviewer upload with the same slot and digest. The producer reopens both through Casework's protected result-file API. Flow selects the exact confirmed `reportVersion` from the signed `report` field and places one copy in a separate Documents store. Its content verdict and digest must match the selected file. It has no grant, rendering or notification operation. The original signed files remain under the Casework custodian's control.

## Change an installation

The native owner definitions are in [issuance_owners.py](issuance_owners.py). The [mapping files](../mappings/issuance/) select the BReg and Casework capabilities. Each normal run regenerates their exports from the actual owner explanations and compares them byte for byte with the reviewed project before building. Keep new owner definitions, mappings, exports, policy pins, access profiles and role bindings together. Review new plans separately and keep the prior package and authority available for in-flight work. The example creates fresh records. For an existing service, add the nullable issue field first, preserve earlier record revisions and require the timestamp only on the post-commit projection. A write-once issue field cannot be reset on a later renewal.

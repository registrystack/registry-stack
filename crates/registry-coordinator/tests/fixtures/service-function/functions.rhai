// Pure Function ABI: one typed object of named inputs, one typed output.
fn draft_request(args) {
    #{reference: args.request.reference}
}

// Only a recognised answer settles the call. Anything else is uncertain, so
// the run holds for same-command recovery instead of guessing.
fn draft_outcome(args) {
    let status = args.response.status;
    let body = args.response.body;
    // Exercise a Transform that recognises the result body even in a 4xx.
    if "draftId" in body {
        return #{state: "accepted", result: #{draftId: body.draftId}};
    }
    if (status == 409 || status == 422) && "reason" in body && body.reason == "not-eligible" {
        return #{state: "refused", code: "not-eligible"};
    }
    #{state: "uncertain"}
}

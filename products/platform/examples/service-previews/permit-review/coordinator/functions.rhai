// Pure Function ABI: one typed object of named inputs, one typed output.

// The page that starts the run supplies the application's revision and an
// opaque digest of it. Casework keeps them as the subject's version.
fn review_request(args) {
    let input = args["input"];
    #{
        policy: #{id: "permit-review"},
        subject: #{
            source: "permits",
            type: "permit-application",
            id: input.applicationId,
            version: input.applicationRevision,
            digest: input.applicationDigest
        },
        requesterReference: input.applicationId,
        context: #{
            mode: "submitted",
            snapshot: #{activity: input.activity, site: input.site}
        }
    }
}

fn assess_request(args) {
    let input = args["input"];
    #{applicationId: input.applicationId, activity: input.activity, site: input.site}
}

// Only a recognised answer settles the call. Anything else is uncertain, so
// the run holds for same-command recovery instead of guessing.
fn assess_outcome(args) {
    let status = args.response.status;
    let body = args.response.body;
    if status == 200 && "assessment" in body {
        return #{state: "accepted", result: #{assessment: body.assessment}};
    }
    #{state: "uncertain"}
}

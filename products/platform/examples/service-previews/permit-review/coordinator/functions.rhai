// Pure Function ABI: one typed object of named inputs, one typed output.
// Every value below comes from the Coordinator's own read of the
// application, never from the starter's input.

fn submitted_route(args) {
    if args.record.data.domainData.status == "submitted" { "submitted" } else { "not-submitted" }
}

fn digest_request(args) {
    let data = args.record.data;
    #{
        applicationId: data.recordId,
        revisionId: data.revisionId,
        activity: data.domainData.activity,
        site: data.domainData.site
    }
}

// Only a well-formed digest settles the call. Anything else is uncertain,
// so the run holds for same-command recovery instead of guessing.
fn digest_outcome(args) {
    let response = args.response;
    if response.status == 200 && "digest" in response.body {
        return #{state: "accepted", result: #{digest: response.body.digest}};
    }
    #{state: "uncertain"}
}

fn review_request(args) {
    let data = args.record.data;
    #{
        policy: #{id: "permit-review"},
        subject: #{
            source: "permits",
            type: "permit-application",
            id: data.recordId,
            version: data.revisionId,
            digest: args.digest.digest
        },
        requesterReference: data.recordId,
        context: #{
            mode: "submitted",
            snapshot: #{activity: data.domainData.activity, site: data.domainData.site}
        }
    }
}

fn assess_request(args) {
    let data = args.record.data;
    #{applicationId: data.recordId, activity: data.domainData.activity, site: data.domainData.site}
}

fn assess_outcome(args) {
    let response = args.response;
    if response.status == 200 && "assessment" in response.body {
        return #{state: "accepted", result: #{assessment: response.body.assessment}};
    }
    #{state: "uncertain"}
}

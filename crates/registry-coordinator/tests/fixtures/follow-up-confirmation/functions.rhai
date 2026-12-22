// Pure Function ABI: one typed object of named inputs, one typed output.
fn issue_request(args) {
    #{recordId: args.request.recordId, revision: args.request.revision}
}

fn issue_outcome(args) {
    if args.response.status == 200 {
        return #{state: "accepted", result: args.response.body};
    }
    #{state: "uncertain"}
}

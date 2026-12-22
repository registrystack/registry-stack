// The connector reserves the reference for one authorised selection before the run.
fn identify_job(args) {
    #{jobId: args.job.jobId}
}

fn accept_job(args) {
    if args.response.body.jobId != args.command.jobId {
        return #{state: "uncertain"};
    }
    #{state: "accepted", result: #{jobId: args.command.jobId}}
}

fn check_status(args) {
    let body = args.response.body;
    if body.jobId != args.command.query.id {
        throw "job-mismatch";
    }
    if body.state == "pending" { return #{state: "pending"}; }
    if body.state == "withheld" { return #{state: "refused", code: "withheld"}; }
    #{state: "complete", result: #{finding: body.state}}
}

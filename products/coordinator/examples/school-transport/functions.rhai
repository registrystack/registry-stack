fn selection_state(args) {
    let selection = args.selection.body;
    if selection.application != args.request.application { throw "application-mismatch"; }
    if (selection.state == "selected") != ("journey" in selection) {
        throw "inconsistent-selection";
    }
    selection.state
}

// A pending or withheld response must also match the frozen request.
fn observe_assessment(args) {
    let journey = args.command.query;
    let report = args.response.body;
    if report.route != journey.route { throw "route-mismatch"; }
    if report.stop != journey.stop { throw "stop-mismatch"; }
    if report.planRevision != journey.planRevision { throw "plan-revision-mismatch"; }
    if report.state == "pending" { return #{state: "pending"}; }
    if report.state == "withheld" { return #{state: "refused", code: "withheld"}; }
    #{state: "complete", result: #{finding: report.state}}
}

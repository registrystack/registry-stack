// The assignment service owns both the lot and the application category.
fn observe_assignment(args) {
    let query = args.command.query;
    let body = args.response.body;
    if body.application != query.application || body.revision != query.revision || body.report != query.report {
        throw "assignment-mismatch";
    }
    if body.state == "pending" { return #{state: "pending"}; }
    if body.state == "refused" { return #{state: "refused", code: "report-refused"}; }
    if body.finding == "unassigned" {
        return #{state: "complete", result: #{finding: "unassigned"}};
    }
    if body.finding != "assigned" { throw "missing-assignment"; }
    #{state: "complete", result: #{
        finding: "assigned", lot: body.lot, assignment: body.assignment, visit: body.visit, category: body.category
    }}
}

fn observe_national(args) {
    laboratory(args, "passed", "failed")
}

fn observe_district(args) {
    laboratory(args, "P", "F")
}

fn laboratory(args, pass, fail) {
    let query = args.command.query;
    let body = args.response.body;
    if body.application != query.application || body.revision != query.revision || body.report != query.report || body.lot != query.lot {
        throw "laboratory-mismatch";
    }
    if body.state == "pending" { return #{state: "pending"}; }
    if body.state == "refused" { return #{state: "refused", code: "report-refused"}; }

    // Require both results even if the first already establishes a failure.
    if (body.cleaning != pass && body.cleaning != fail) || (body.germination != pass && body.germination != fail) {
        throw "laboratory-incomplete";
    }
    let finding = if body.cleaning == pass && body.germination == pass { "satisfactory" } else { "adverse" };
    #{state: "complete", result: #{finding: finding}}
}

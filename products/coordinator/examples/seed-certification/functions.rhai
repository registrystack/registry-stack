// A report belongs to the saved request. A mismatch cannot establish a finding.
fn observe_report(args) {
    let query = args.command.query;
    let body = args.response.body;
    if body.application != query.application || body.revision != query.revision || body.report != query.report {
        throw "report-mismatch";
    }
    let stage = query.report;
    if stage == "laboratory" || stage == "review" || stage == "decision" {
        if body.lot != query.lot { throw "lot-mismatch"; }
    }
    if stage == "decision" && body.review != query.review {
        throw "review-mismatch";
    }
    if body.state == "pending" { return #{state: "pending"}; }
    if body.state == "refused" { return #{state: "refused", code: "report-refused"}; }

    let finding = body.finding;
    let result = #{finding: finding};
    if stage == "inspection" {
        if body.visitRecorded != true || (finding != "satisfactory" && finding != "adverse") {
            throw "inspection-incomplete";
        }
    } else if stage == "assignment" {
        if finding == "assigned" {
            result.lot = body.lot;
            result.assignment = body.assignment;
            result.visit = body.visit;
        } else if finding != "unassigned" {
            throw "assignment-incomplete";
        }
    } else if stage == "laboratory" {
        // Both results must be present and consistent with the reported finding.
        let cleaning = body.cleaning;
        let germination = body.germination;
        if (cleaning != "passed" && cleaning != "failed") || (germination != "passed" && germination != "failed") {
            throw "laboratory-incomplete";
        }
        let expected = if cleaning == "passed" && germination == "passed" { "satisfactory" } else { "adverse" };
        if finding != expected { throw "laboratory-inconsistent"; }
    } else if stage == "review" {
        if finding != "recommended" && finding != "unsupported" {
            throw "review-incomplete";
        }
        result.review = body.review;
    } else if stage == "decision" {
        if body.separateOfficer != true || (finding != "certified" && finding != "declined") {
            throw "decision-incomplete";
        }
    } else {
        throw "unknown-report";
    }
    #{state: "complete", result: result}
}

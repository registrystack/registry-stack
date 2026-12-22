fn report_request(args) {
    let data = args.record.data;
    #{path: "sites/report", query: #{id: data.recordId, revision: data.revisionId}}
}

fn report_observation(args) {
    let body = args.response.body;
    if body.revision != args.command.query.revision {
        throw "report-for-another-revision";
    }
    if body.state == "pending" {
        return #{state: "pending"};
    }
    #{state: "complete", result: #{revision: body.revision, finding: body.state}}
}

fn subject(data) {
    #{
        source: "permits", type: "permit-application",
        id: data.recordId, version: data.revisionId, digest: data.domainData.digest
    }
}

fn site_question(args) {
    let data = args.record.data;
    #{
        policy: #{id: "site-question"},
        subject: subject(data),
        requesterReference: data.recordId,
        context: #{mode: "submitted", snapshot: #{revision: data.revisionId}}
    }
}

fn review_request(args) {
    let data = args.record.data;
    if args.report.result.revision != data.revisionId {
        throw "report-for-another-revision";
    }
    #{
        policy: #{id: "permit-review"},
        subject: subject(data),
        requesterReference: data.recordId,
        context: #{
            mode: "submitted",
            snapshot: #{finding: args.report.result.finding, reportRevision: args.report.result.revision}
        }
    }
}

// Name the version that the officer returned and the report it was based on.
// A draft saved after that is not what the officer reviewed.
fn overdue_question(args) {
    if args.record.data.revisionId != args.result.subject.version {
        throw "record-was-not-reviewed";
    }
    #{
        policy: #{id: "overdue-correction"},
        subject: args.result.subject,
        requesterReference: args.result.subject.id,
        context: #{
            mode: "submitted",
            snapshot: #{reviewResult: args.result.resultId, finding: args.report.result.finding}
        }
    }
}

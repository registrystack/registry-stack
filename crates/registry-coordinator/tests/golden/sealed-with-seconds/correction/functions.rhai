// The synthetic register stores the digest with each submitted revision.
fn review_request(args) {
    let data = args.record.data;
    if data.domainData.status != "submitted" {
        throw "application-not-submitted";
    }
    #{
        policy: #{id: "permit-review"},
        subject: #{
            source: "permits", type: "permit-application",
            id: data.recordId, version: data.revisionId, digest: data.domainData.digest
        },
        requesterReference: data.recordId,
        context: #{
            mode: "submitted",
            snapshot: #{activity: data.domainData.activity, site: data.domainData.site}
        }
    }
}

// Notify a single institutional mailbox, never an unverified applicant address.
fn notice_request(args) {
    #{
        senderProfile: "transactional",
        to: #{ email: "permits@example.invalid" },
        template: #{ id: "application-revision-approved", version: "1" },
        locale: "en",
        data: #{
            applicationReference: args.result.subject.id,
            reviewedRevision: args.result.subject.version,
            reviewResult: args.result.resultId
        }
    }
}

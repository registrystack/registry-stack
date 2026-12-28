// Only the job's declared projection is available to this example Proposal.
fn map_submission(exchange) {
    let item = exchange.body;
    #{
        startInput: #{ input: #{
            sourceSubmissionId: item["__id"],
            respondentName: item["respondent_name"],
            householdSize: item["household.household_size"]
        } },
        submitBody: #{}
    }
}

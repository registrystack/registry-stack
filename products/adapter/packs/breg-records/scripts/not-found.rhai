// Match only BReg's closed problem codes and their corresponding native
// statuses. No source detail or caller-controlled text selects an outcome.
fn is_not_found(exchange) {
    let body = exchange.body;
    exchange.headers.camelhttpresponsecode == 404
        && type_of(body) == "map"
        && body.status == 404
        && body.code == "resource.not-found"
}

// BReg refuses the record content: an Action refused it, or a field broke a rule
// of its Record type. Both are final.
fn is_invalid_request(exchange) {
    let body = exchange.body;
    exchange.headers.camelhttpresponsecode == 422
        && type_of(body) == "map"
        && body.status == 422
        && (body.code == "action.refused" || body.code == "field.rule-failed")
}

// BReg refuses a request it cannot accept as sent: one with an invalid shape, a
// direct write to a Record type whose changes need a Proposal, or a move that its
// Record hierarchy does not allow. All are final.
fn is_rejected_request(exchange) {
    let body = exchange.body;
    let status = exchange.headers.camelhttpresponsecode;
    type_of(body) == "map"
        && body.status == status
        && ((status == 400 && body.code == "request.invalid")
            || (status == 409
                && (body.code == "mutation.proposal-required"
                    || body.code == "hierarchy.cycle"
                    || body.code == "hierarchy.too-deep"
                    || body.code == "hierarchy.move-too-large")))
}

// Match only BReg's closed problem codes and their corresponding native
// statuses. No source detail or caller-controlled text selects an outcome.
fn is_not_found(exchange) {
    let body = exchange.body;
    exchange.headers.camelhttpresponsecode == 404
        && type_of(body) == "map"
        && body.status == 404
        && body.code == "resource.not-found"
}

fn is_invalid_request(exchange) {
    let body = exchange.body;
    exchange.headers.camelhttpresponsecode == 422
        && type_of(body) == "map"
        && body.status == 422
        && body.code == "action.refused"
}

// BReg refuses a request it cannot accept as sent: one with an invalid shape, or
// a direct write to a Record type whose changes need a Proposal. Both are final.
fn is_rejected_request(exchange) {
    let body = exchange.body;
    let status = exchange.headers.camelhttpresponsecode;
    type_of(body) == "map"
        && body.status == status
        && ((status == 400 && body.code == "request.invalid")
            || (status == 409 && body.code == "mutation.proposal-required"))
}

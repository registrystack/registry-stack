// The caller cannot supply a receipt or a new operation key in the body.
fn create(exchange) {
    if exchange.body.len() != 1 || type_of(exchange.body.application_ref) != "string" ||
       exchange.body.application_ref == "" {
        throw "invalid request";
    }
    #{applicationRef: exchange.body.application_ref, requestKey: exchange.headers["idempotency-key"]}
}

fn close(exchange) {
    let key = "sha256:" + exchange.headers.recordid;
    if key != exchange.headers["idempotency-key"] || exchange.body.len() != 1 ||
       type_of(exchange.body.request_digest) != "string" {
        throw "invalid settlement";
    }
    #{requestKey: key, requestDigest: exchange.body.request_digest}
}

fn project(exchange) {
    let status = exchange.headers.camelhttpresponsecode;
    let body = exchange.body;
    let key = exchange.headers["idempotency-key"] ?? ("sha256:" + exchange.headers.recordid);
    // Something in front of the partner can answer 404 too. Only the partner
    // repeats the key that it does not know.
    if status == 404 {
        if type_of(body) != "map" || body.requestKey != key { throw "uncorrelated receipt"; }
        return #{source_status: 404};
    }
    if body.requestKey != key || body.len() != 3 || type_of(body.requestDigest) != "string" {
        throw "uncorrelated receipt";
    }
    let result = #{request_key: key, request_digest: body.requestDigest, source_status: status};
    if (status == 200 || status == 201) && type_of(body.id) == "string" && body.id != "" {
        result.id = body.id;
    } else if (status == 409 && (body.code == "slot_taken" || body.code == "duplicate_key")) ||
              (status == 410 && body.code == "key_retired") {
        result.code = body.code;
    } else {
        throw "unknown outcome";
    }
    result
}

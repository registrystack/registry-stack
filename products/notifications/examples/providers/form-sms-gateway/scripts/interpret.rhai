// Classify the provider's answer. A 2xx names the message sid; an error body
// carries a numeric provider code, kept as the failure code.
fn interpret(response) {
    let body = response.body;
    let is_map = type_of(body) == "map";
    if response.status >= 200 && response.status < 300 {
        if is_map && type_of(body.sid) == "string" && body.error_code == () {
            return #{ outcome: "accepted", providerReference: body.sid };
        }
        return #{ outcome: "maybe-sent" };
    }
    // A gateway that refuses the sign-in has not taken the message.
    if response.status == 401 || response.status == 429 || response.status == 503 {
        return #{ outcome: "transient" };
    }
    // The request was written, so the gateway may have acted on it.
    if response.status == 408 || response.status >= 500 {
        return #{ outcome: "maybe-sent" };
    }
    if is_map && type_of(body.code) == "i64" {
        return #{ outcome: "permanent", code: "gateway." + body.code };
    }
    #{ outcome: "permanent", code: "http." + response.status }
}

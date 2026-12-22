// The synthetic register resolves one scoped selector to one canonical ID
// and returns a continuation for the roster at the same register snapshot.
fn resolve(exchange) {
    let result = exchange.body;
    if result.type_of() != "map" || result.total != 1 ||
        result.selector != exchange.properties.selector ||
        result.id.type_of() != "string" || result.id == "" ||
        result.snapshot.type_of() != "string" || result.snapshot == "" {
        throw "resolution-unavailable";
    }
    #{id: result.id, snapshot: result.snapshot}
}

// This expression owns the actual path slot. A stale continuation must stop
// before disclosing even the wrong household ID to the roster endpoint.
fn roster_key(exchange) {
    let original = exchange.properties.resolved;
    if exchange.body.link != original.id { throw "stale-reference"; }
    original.id
}

fn facts(exchange) {
    let original = exchange.properties.resolved;
    let result = exchange.body;
    if result.type_of() != "map" || result.id != original.id ||
        result.snapshot != original.snapshot || result.complete != true ||
        result.members.type_of() != "array" {
        throw "roster-unavailable";
    }
    #{lookup: "matched", facts: #{members: result.members}}
}

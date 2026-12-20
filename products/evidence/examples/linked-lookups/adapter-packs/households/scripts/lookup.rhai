fn resolve(exchange) {
    let result = exchange.body;
    if (result.total == 1) != result.contains("record") { throw "inconsistent count"; }
    if result.total == 0 { return #{lookup: "no-match"}; }
    if result.total == 2 { return #{lookup: "ambiguous"}; }
    if result.total != 1 || result.record.householdRef != exchange.properties.requested {
        throw "unexpected subject";
    }
    #{lookup: "matched", facts: #{household_id: result.record.id}}
}

fn extract(exchange) {
    let record = exchange.body;
    if record.householdId != exchange.properties.resolved {
        throw "unexpected household";
    }
    #{lookup: "matched", facts: #{members: record.members}}
}

fn resolve(exchange) {
    let result = exchange.body;
    if (result.total == 1) != result.contains("record") { throw "inconsistent count"; }
    if result.total == 0 { return #{lookup: "no-match"}; }
    if result.total == 2 { return #{lookup: "ambiguous"}; }
    if result.total != 1 || result.record.record_id != exchange.properties.requested {
        throw "unexpected subject";
    }
    #{lookup: "matched", facts: #{district_id: result.record.district_id}}
}

fn extract(exchange) {
    let record = exchange.body;
    if record.district_id != exchange.properties.resolved {
        throw "unexpected district";
    }
    #{lookup: "matched", facts: #{code: record.code}}
}

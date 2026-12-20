// Accept one complete synthetic identifier in this deployment's namespace.
fn check_identifier(value) {
    let prefix = "TeiSynthetic";
    if value.type_of() != "string" || !value.starts_with(prefix) || value.len() != prefix.len() + 2 {
        throw "invalid-identifier";
    }
    for digit in value.sub_string(prefix.len()).chars() {
        if !"0123456789".contains(digit) { throw "invalid-identifier"; }
    }
}

fn selected_members(value, names) {
    if value.type_of() != "map" { return value; }
    let selected = #{};
    for name in names {
        if value.contains(name) { selected[name] = value[name]; }
    }
    selected
}

fn project_response(exchange) {
    let raw = exchange.body;
    if raw.type_of() != "map" { return raw; }
    if raw.contains("error") || raw.contains("errors") { throw "provider-error"; }
    let projected = #{};
    if raw.contains("pager") {
        projected.pager = selected_members(raw.pager, ["page", "pageSize", "total", "pageCount"]);
    }
    if raw.contains("trackedEntities") {
        if raw.trackedEntities.type_of() != "array" {
            projected.trackedEntities = raw.trackedEntities;
        } else {
            let records = [];
            for record in raw.trackedEntities {
                if record.type_of() != "map" {
                    records.push(record);
                    continue;
                }
                let selected = selected_members(record, ["trackedEntity"]);
                if record.contains("attributes") {
                    if record.attributes.type_of() != "array" {
                        selected.attributes = record.attributes;
                    } else {
                        let attributes = [];
                        for attribute in record.attributes {
                            attributes.push(selected_members(attribute, ["attribute", "value"]));
                        }
                        selected.attributes = attributes;
                    }
                }
                records.push(selected);
            }
            projected.trackedEntities = records;
        }
    }
    projected
}

fn unique_record(exchange) {
    let response = exchange.body;
    let pager = response.pager;
    let records = response.trackedEntities;
    let expected_page_count = (pager.total + pager.pageSize - 1) / pager.pageSize;
    if pager.pageCount != expected_page_count { throw "inconsistent-page-count"; }
    if pager.total == 0 {
        if records.len() != 0 { throw "inconsistent-empty-page"; }
        return #{lookup: "no-match"};
    }
    if pager.total > 1 {
        if records.len() != 2 { throw "inconsistent-ambiguous-page"; }
        return #{lookup: "ambiguous"};
    }
    if records.len() != 1 { throw "inconsistent-unique-page"; }

    let record = records[0];
    if !record.contains("trackedEntity") { throw "missing-tracked-entity"; }
    let returned_reference = record.trackedEntity;
    check_identifier(returned_reference);
    let expected_reference = exchange.properties.requestedRecordReference;
    if returned_reference.type_of() != expected_reference.type_of() || returned_reference != expected_reference {
        throw "returned-identity-mismatch";
    }
    if !record.contains("attributes") { throw "missing-attributes"; }
    record
}

fn one_attribute(record, uid) {
    let found = [];
    for attribute in record.attributes {
        if attribute.attribute == uid { found.push(attribute.value); }
    }
    if found.len() != 1 { throw "attribute-not-unique"; }
    found[0]
}

fn lookup_link(exchange) {
    let record = unique_record(exchange);
    if record.contains("lookup") { return record; }
    let link = one_attribute(record, "Ref00000001");
    check_identifier(link);
    #{lookup: "matched", facts: #{linked_entity: link}}
}

fn lookup_status(exchange) {
    let record = unique_record(exchange);
    if record.contains("lookup") { throw "linked-record-not-unique"; }
    let status = one_attribute(record, "Sta00000001");
    let normalized = if status == "ACTIVE" { "ACTIVE" }
        else if status == "INACTIVE" { "INACTIVE" }
        else { throw "unknown-status"; };
    #{lookup: "matched", facts: #{
        record_reference: record.trackedEntity,
        status_code: normalized
    }}
}

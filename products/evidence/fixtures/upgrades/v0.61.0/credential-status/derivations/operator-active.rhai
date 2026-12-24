// Evidence Function derive-operator interface assertion-derive/v1
fn authored_derive(facts, selectors, context) {
    [#{output: "operator-active", value: facts.active == true && facts.status == "active"}]
}

fn derive(facts, selectors, context) {
    let declared = #{
        "operator-active": "urn:example:concept:operator-active:v1",
    };
    let values = authored_derive(facts, selectors, context);
    let result = [];
    for value in values {
        if type_of(value) != "map" || !value.contains("output") || !value.contains("value") || value.len() != 2 || !declared.contains(value.output) { throw("undeclared_output"); }
        result.push(#{concept_id: declared[value.output], value: value.value});
    }
    result
}

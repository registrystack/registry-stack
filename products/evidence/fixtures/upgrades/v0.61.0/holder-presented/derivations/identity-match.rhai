// Evidence Function derive-name-match interface assertion-derive/v1
// The enforcement boundary is not this derivation. The wallet presentation
// protocol already compared the disclosed `name` claim against the subject's
// `expected-name` selector value (comparedClaim, comparedSelector and
// normalisationProfile under acquisition.holderPresented), in constant time,
// before any derivation runs. A mismatch never reaches this function: the
// runtime answers 422 evidence.unavailable instead. This derivation only
// states the already-enforced result as the `name-matches` output, repeating
// the same reviewed normalisation so the output stays an exact comparison.
fn authored_derive(facts, selectors, context) {
    let presented = normalise_name("name-match-v1", facts.name);
    let expected = normalise_name("name-match-v1", selectors["subject"].values["expected-name"]);
    [#{output: "name-matches", value: presented == expected}]
}

fn derive(facts, selectors, context) {
    let declared = #{
        "name-matches": "urn:example:concept:name-matches:v1",
    };
    let values = authored_derive(facts, selectors, context);
    let result = [];
    for value in values {
        if type_of(value) != "map" || !value.contains("output") || !value.contains("value") || value.len() != 2 || !declared.contains(value.output) { throw("undeclared_output"); }
        result.push(#{concept_id: declared[value.output], value: value.value});
    }
    result
}

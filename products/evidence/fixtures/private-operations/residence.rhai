fn derive(facts, selectors, evaluation_context) {
    let code = required(facts.official_residence_code, "required_fact_missing");
    let north = code == "R-101" || code == "R-102";
    if !north && code != "R-201" {
        required((), "unknown_controlled_code");
    }
    [#{
        concept_id: "urn:example:fixture:concept:in-region",
        value: north
    }]
}

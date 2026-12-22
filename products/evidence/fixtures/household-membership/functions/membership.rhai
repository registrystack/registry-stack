fn derive(facts, selectors, context) {
    [#{output: "finding", value: set_contains(facts.members, selectors.candidate.values["person-id"])}]
}

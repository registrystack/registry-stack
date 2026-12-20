fn member_character(c) {
    (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

fn derive(facts, selectors, context) {
    // The selector fixes four bytes. Enforce the roster's ID grammar locally.
    let candidate = selectors.candidate.values["member-id"];
    if candidate[0] != 'M' || candidate[1] != '-' ||
       !member_character(candidate[2]) || !member_character(candidate[3]) {
        return required((), "invalid_member_id");
    }
    [#{output: "is-member", value: list_contains(facts.members, candidate)}]
}

// The enforcement boundary is not this derivation. The wallet presentation
// protocol already compared the disclosed `name` claim against the subject's
// `expected-name` selector value (comparedClaim, comparedSelector and
// normalisationProfile under acquisition.holderPresented), in constant time,
// before any derivation runs. A mismatch never reaches this function: the
// runtime answers 422 evidence.unavailable instead. This derivation only
// states the already-enforced result as the `name-matches` output, repeating
// the same reviewed normalisation so the output stays an exact comparison.
fn derive(facts, selectors, context) {
    let presented = normalise_name("name-match-v1", facts.name);
    let expected = normalise_name("name-match-v1", selectors["subject"].values["expected-name"]);
    [#{output: "name-matches", value: presented == expected}]
}

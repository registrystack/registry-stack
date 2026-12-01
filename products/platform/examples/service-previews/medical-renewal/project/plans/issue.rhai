// Creates an active licence. The renewal limit starts three years after the
// first expiry. Dates arrive as YYYY-MM-DD strings, which order as dates.
fn plan(ctx) {
    let issued_on = ctx.inputs["issued-on"];
    let expires_on = ctx.inputs["expires-on"];
    if expires_on <= issued_on {
        return #{refusal: #{code: "expiry-not-after-issue", field: "expires-on"}};
    }
    #{effects: [#{
        id: "licence",
        set: #{
            "licence-number": ctx.inputs["licence-number"],
            "holder-ref": ctx.inputs["holder-ref"],
            "holder-name": ctx.inputs["holder-name"],
            profession: ctx.inputs.profession,
            jurisdiction: ctx.inputs.jurisdiction,
            status: "active",
            "issued-on": issued_on,
            "expires-on": expires_on,
            "renewable-until": add_months(expires_on, 36)
        }
    }]}
}

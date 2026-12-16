fn plan(ctx) {
    let days = ctx.inputs["valid-days"];
    if days < 1 || days > 30 {
        return #{refusal: #{code: "validity-out-of-range", field: "valid-days"}};
    }

    #{effects: [#{
        id: "invitation",
        set: #{
            party: #{fromInput: "party"},
            "code-digest": ctx.inputs["code-digest"],
            "issued-by": ctx.inputs["issued-by"],
            status: "open",
            "redeemable-until": add_days(today(), days),
            "mandate-until": ctx.inputs["mandate-until"]
        }
    }]}
}

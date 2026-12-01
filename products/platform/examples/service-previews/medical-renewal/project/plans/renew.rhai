// Sets the new expiry and moves the renewal limit to three years after it.
// The commit guards on the renew Action, not this plan, refuse a renewal that
// shortens validity or goes past the stored renewal limit.
fn plan(ctx) {
    let new_expires_on = ctx.inputs["new-expires-on"];
    #{effects: [#{
        id: "licence",
        set: #{
            "expires-on": new_expires_on,
            "renewable-until": add_months(new_expires_on, 36)
        }
    }]}
}

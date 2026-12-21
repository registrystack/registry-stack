fn plan(ctx) {
    // All copied inputs are compared with the locked predecessor at commit.
    let bill = ctx.inputs;
    if bill["bill-version"] >= 9007199254740991 {
        return #{refusal: #{code: "bill-version-exhausted", field: "bill-version"}};
    }
    #{
        effects: [
            #{
                id: "successor",
                set: #{
                    "institution-id": bill["institution-id"],
                    "service-id": bill["service-id"],
                    "request-id": bill["request-id"],
                    "payer-id": bill["payer-id"],
                    "payer-financial-address": bill["payer-financial-address"],
                    "tariff-id": bill["tariff-id"],
                    "tariff-version": bill["tariff-version"],
                    "tariff-digest": bill["tariff-digest"],
                    "bill-version": bill["bill-version"] + 1,
                    "bill-digest": bill["bill-digest"],
                    "amount-minor": bill["amount-minor"],
                    currency: bill.currency,
                    "currency-scale": bill["currency-scale"],
                    simulation: bill.simulation,
                    "payment-state": "due-unbound"
                }
            },
            #{
                id: "predecessor",
                set: #{"successor-bill": #{fromEffect: "successor"}}
            }
        ]
    }
}

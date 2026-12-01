fn plan(ctx) {
    let legal_name = ctx.inputs["legal-name"];
    legal_name.trim();
    if legal_name == "" {
        return #{refusal: #{code: "blank-business-name", field: "legal-name"}};
    }

    let registration_number = ctx.inputs["registration-number"];
    registration_number.trim();
    if registration_number == "" {
        return #{refusal: #{code: "blank-registration-number", field: "registration-number"}};
    }

    #{effects: [#{
        id: "business",
        set: #{
            "legal-name": legal_name,
            "registration-number": registration_number,
            "registering-office": "central",
            status: "registered"
        }
    }]}
}

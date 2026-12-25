fn plan(ctx) {
    let finding = ctx.inputs["finding"];
    let found = #{
        accessible: ctx.inputs["accessible"],
        "inspection-due-on": ctx.inputs["due-on"],
        finding: finding
    };
    if "follow-up" in ctx.inputs {
        found["visit-purpose"] = ctx.inputs["follow-up"];
    }
    // Mistakes of a script that BReg must refuse: a required field that it
    // clears, a field that the plan does not declare, and values of another type.
    if finding == "no number of desks" {
        return #{effects: [#{id: "office", set: found, clear: ["desks"]}]};
    }
    found["desks"] = ctx.inputs["desks"];
    let mistakes = #{
        "undeclared field": #{name: "Renamed"},
        "text for a number": #{desks: "two"},
        "text for a boolean": #{accessible: "yes"},
        "number for a date": #{"inspection-due-on": 7},
        "number for a text": #{finding: 7}
    };
    if finding in mistakes {
        found += mistakes[finding];
    }
    #{effects: [#{id: "office", set: found}]}
}

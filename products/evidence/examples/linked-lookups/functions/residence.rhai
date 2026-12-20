fn derive(facts, selectors, context) {
    if facts.code == "N" { return [#{output: "region", value: "north"}]; }
    if facts.code == "S" { return [#{output: "region", value: "south"}]; }
    throw "unknown district code";
}

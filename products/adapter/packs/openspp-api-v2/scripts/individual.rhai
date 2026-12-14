// OpenSPP always includes identifiers in a sparse result. The system and
// value must match on the same entry, irrespective of identifier order.
fn exact_match(exchange) {
    let person = exchange.body;
    if type_of(person) != "map" || person["type"] != "Individual"
        || type_of(person.active) != "bool" || type_of(person.identifier) != "array" {
        return false;
    }
    let system = "urn:openspp:vocab:id-type#" + exchange.properties.idType;
    let matches = 0;
    for identifier in person.identifier {
        if type_of(identifier) != "map" { return false; }
        if identifier.system == system && identifier.value == exchange.properties.requestedId {
            matches += 1;
        }
    }
    matches == 1
}

// Keep secondary identifiers and any extra fields out of the source page.
fn individual_status(exchange) {
    #{items: [#{key: exchange.properties.requestedId, value: #{active: exchange.body.active}}]}
}

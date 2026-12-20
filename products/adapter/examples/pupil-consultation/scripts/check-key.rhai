// An exact read must not return someone else's record.
fn wrong_pupil(exchange) {
    let items = exchange.body.items;
    items.len() == 1 && items[0].key != exchange.properties.pupilKey
}

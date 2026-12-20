fn next_inputs(exchange) {
    let transfer = exchange.properties.transfer;
    let input = #{};
    input[transfer.to] = exchange.body.facts[transfer.from];
    input
}

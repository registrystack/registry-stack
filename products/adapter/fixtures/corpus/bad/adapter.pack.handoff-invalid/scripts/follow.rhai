// Expect adapter.pack.handoff-invalid. The facade template cannot use this helper.
// target/debug/adapterctl check products/adapter/fixtures/corpus/bad/adapter.pack.handoff-invalid/project.yaml
fn next_inputs(exchange) {
    let transfer = exchange.properties.transfer;
    let input = #{};
    input[transfer.to] = exchange.body.facts[transfer.from];
    input
}

// The function's answer, its status and the message it wrote, as the step
// result. Any other answer leaves the call uncertain.
fn function_answer(args) {
    let response = args.response;
    if "message" in response.body {
        return #{state: "accepted", result: #{status: response.status, message: response.body.message}};
    }
    #{state: "uncertain"}
}

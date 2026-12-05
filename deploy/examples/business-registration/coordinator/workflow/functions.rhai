// The function's answer, its status and the message it wrote, as the step
// result. A 403 with no body, register-business's answer to a caller that is
// not a person, is accepted with an empty message. Any other answer leaves the
// call uncertain.
fn function_answer(args) {
    let response = args.response;
    if type_of(response.body) == "map" && "message" in response.body {
        return #{state: "accepted", result: #{status: response.status, message: response.body.message}};
    }
    if response.status == 403 && type_of(response.body) == "()" {
        return #{state: "accepted", result: #{status: 403, message: ""}};
    }
    #{state: "uncertain"}
}

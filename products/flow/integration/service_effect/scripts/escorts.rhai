fn transform(input) {
    let required = (input.pupils + 11) / 12;
    let cover = if input.escorts >= required { "adequate" } else { "short" };
    #{required: required, cover: cover}
}

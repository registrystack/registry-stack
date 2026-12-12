// SPDX-License-Identifier: Apache-2.0

use axum::{extract::Request, response::Response, Router};
use tower::ServiceExt as _;

pub async fn send_and_check_echo(app: &Router, request: Request) -> Response {
    const HEADER: &str = "registry-acting-for";
    let party = request.headers().get(HEADER).cloned();
    let response = app.clone().oneshot(request).await.unwrap();
    let mut echoes = response.headers().get_all(HEADER).iter();
    let expected = party.as_ref().filter(|_| response.status().is_success());
    assert_eq!(echoes.next(), expected, "unexpected Registry-Acting-For");
    assert!(
        echoes.next().is_none(),
        "multiple Registry-Acting-For values"
    );
    response
}

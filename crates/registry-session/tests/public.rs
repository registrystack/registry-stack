// SPDX-License-Identifier: Apache-2.0
//! The public routes and the gateway check, end to end over loopback HTTP
//! against an in-process provider.

mod support;

use std::time::Duration;

use axum::http::StatusCode;
use registry_platform_posture::{Posture, POSTURE_HEADER};
use support::{
    acting_for_json, assert_acting_for_mutation_ok, assert_journal_pair, assert_journal_redacted,
    audience_of, fixture_audit_hasher, journal_reference, parse_journal_lines, AuditSink,
    ExpectedJournalPair, Harness, Options, ACTING_FOR_CLASS, ACTING_FOR_PATH, CASEWORK_AUDIENCE,
    CITIZEN_CLIENT, DOCUMENTS_AUDIENCE, FLOW_COOKIE, PERSON_AUDIENCE, PRINCIPAL_CLASS,
    SESSION_COOKIE, STAFF_CLIENT,
};

fn bearer(page: &support::Page) -> String {
    page.header("authorization")
        .expect("an authorization header")
        .strip_prefix("Bearer ")
        .expect("a bearer token")
        .to_owned()
}

#[tokio::test]
async fn a_citizen_signs_in_in_one_hop() {
    let harness = Harness::start().await;
    let signed_in = harness.sign_in("/apply/start", "citizen-a").await;
    assert_eq!(signed_in.hops, 1);

    let page = &signed_in.page;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(page.continue_path().as_deref(), Some("/apply/start"));
    assert!(page
        .body
        .contains("<a class=\"action\" href=\"/apply/start\""));
    assert!(!page.body.contains("<script"));
    assert_eq!(page.header("cache-control"), Some("no-store"));
    assert_eq!(page.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(page.header("referrer-policy"), Some("no-referrer"));
    assert_eq!(
        page.header("content-security-policy"),
        Some(
            "default-src 'none'; style-src 'sha256-Uou5P4UL02WdpLrG0eixDSyRVm5p1DKM6vULXKOqg08='; base-uri 'none'; frame-ancestors 'none'"
        )
    );
    assert!(!page.marked());

    let session = page.set_cookie(SESSION_COOKIE).expect("session cookie");
    for attribute in ["HttpOnly", "SameSite=Lax", "Path=/", "Max-Age="] {
        assert!(session.contains(attribute), "{attribute}");
    }
    assert!(!session.contains("Domain"));
    let cleared = page.set_cookie(FLOW_COOKIE).expect("flow cookie cleared");
    assert!(cleared.contains("Max-Age=0"));

    let me = harness.get("/session/me", Some(&signed_in.cookie)).await;
    assert_eq!(me.status, StatusCode::OK);
    let body = me.json();
    assert_eq!(body["signIn"], "citizen");
    assert_eq!(body["claims"]["sub"], "citizen-a");
    assert_eq!(body["claims"]["name"], "Name of citizen-a");
    assert!(!me.body.to_ascii_lowercase().contains("token"));
    assert!(!me.marked());

    let allowed = harness
        .check("GET", "/api/registry/records", Some(&signed_in.cookie))
        .await;
    assert_eq!(allowed.status, StatusCode::OK);
    assert_eq!(audience_of(&bearer(&allowed)), PERSON_AUDIENCE);
    assert!(!allowed.marked());
}

#[tokio::test]
async fn an_exact_root_page_selects_its_sign_in_kind_and_checks_only_root() {
    let harness = Harness::start_with(Options {
        functions: true,
        edit: Box::new(|text| text.replace("prefix: /apply/", "prefix: /\n    match: exact")),
        ..Options::default()
    })
    .await;
    let staff = harness.sign_in("/staff/", "staff-reader").await;
    let wrong_role = harness
        .check("GET", "/?view=home", Some(&staff.cookie))
        .await;
    assert_eq!(wrong_role.status, StatusCode::FOUND);
    assert_eq!(
        wrong_role.location(),
        "/session/sign-in?return=%2F%3Fview%3Dhome"
    );

    let citizen = harness.sign_in("/?view=home", "citizen-reader").await;
    assert_eq!(citizen.page.continue_path().as_deref(), Some("/?view=home"));
    let me = harness.get("/session/me", Some(&citizen.cookie)).await;
    assert_eq!(me.json()["signIn"], "citizen");
    let home = harness
        .check("GET", "/?view=home", Some(&citizen.cookie))
        .await;
    assert_eq!(home.status, StatusCode::OK);
    assert!(home.header("authorization").is_none());
    assert!(home.header("registry-call-pass").is_none());

    for path in [
        "/assets/home.js",
        "/session/me",
        "/api/functions/renew",
        "/api/registry/v1/registry",
        "/products/permits/v1/registry",
        "/registry-call-pass",
    ] {
        let refused = harness.start_sign_in(path).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(refused.json()["code"], "session.return-refused", "{path}");
    }
    let unknown = harness.check("GET", "/api/functions/absent", None).await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.json()["code"], "session.not-found");
}

#[tokio::test]
async fn session_cookies_are_secure_and_host_only_in_both_postures() {
    let production = Harness::start_with(Options {
        posture: Posture::Production,
        ..Options::default()
    })
    .await;
    let development = Harness::start().await;
    assert!(development.public.starts_with("http://127.0.0.1:"));

    let production_origin = production.public.replacen("http:", "https:", 1);
    for (harness, origin, mark) in [
        (&production, production_origin.as_str(), None),
        (
            &development,
            development.public.as_str(),
            Some("development"),
        ),
    ] {
        let start = harness.start_sign_in("/apply/").await;
        assert_eq!(start.status, StatusCode::FOUND);
        assert_host_cookie(&start, "__Host-registry-signin");
        assert_eq!(start.header(POSTURE_HEADER), mark);

        let out = harness.sign_out(None, &[("origin", origin)]).await;
        assert_eq!(out.status, StatusCode::SEE_OTHER);
        assert_host_cookie(&out, "__Host-registry-session");
        assert_eq!(out.header(POSTURE_HEADER), mark);

        let check = harness.check("GET", "/api/registry/records", None).await;
        assert_eq!(check.status, StatusCode::UNAUTHORIZED);
        assert_eq!(check.header(POSTURE_HEADER), mark);
    }

    let signed_in = development.sign_in("/apply/", "citizen-a").await;
    assert_host_cookie(&signed_in.page, "__Host-registry-session");
    let audit = development.audit_text();
    assert!(audit.lines().any(|line| {
        let record: serde_json::Value = serde_json::from_str(line).expect("audit record");
        record["posture"] == "development"
    }));
}

fn assert_host_cookie(page: &support::Page, name: &str) {
    let value = page
        .set_cookie(name)
        .unwrap_or_else(|| panic!("expected Set-Cookie to name {name}"));
    let attributes: Vec<_> = value.split(';').skip(1).map(str::trim).collect();
    for attribute in ["Secure", "HttpOnly", "SameSite=Lax", "Path=/"] {
        assert!(attributes.contains(&attribute), "{name} needs {attribute}");
    }
    assert!(!attributes
        .iter()
        .any(|attribute| attribute.to_ascii_lowercase().starts_with("domain=")));
}

#[tokio::test]
async fn development_can_use_namespaced_cookies_over_http() {
    let namespace = "00000000000040008000000000000123";
    let harness = Harness::start_with(Options {
        extra_document: format!("cookieNamespace: \"{namespace}\"\n"),
        ..Options::default()
    })
    .await;
    let start = harness.start_sign_in("/apply/").await;
    assert_eq!(start.status, StatusCode::FOUND);
    let flow_name = &format!("registry-signin-{namespace}");
    let session_name = &format!("registry-session-{namespace}");
    let flow = start
        .cookie_pair(flow_name)
        .expect("namespaced sign-in cookie");
    let callback = harness.authorize_as(start.location(), "citizen-a").await;
    let completed = harness.callback(&callback, Some(&flow)).await;
    assert_eq!(completed.status, StatusCode::OK);
    let session = completed
        .cookie_pair(session_name)
        .expect("namespaced session cookie");
    let me = harness.get("/session/me", Some(&session)).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.json()["claims"]["sub"], "citizen-a");
    let allowed = harness
        .check("GET", "/api/registry/records", Some(&session))
        .await;
    assert_eq!(allowed.status, StatusCode::OK);
    let out = harness
        .sign_out(Some(&session), &[("origin", &harness.public)])
        .await;
    assert_eq!(out.status, StatusCode::SEE_OTHER);
    let check = harness
        .check("GET", "/api/registry/records", Some(&session))
        .await;
    assert_eq!(check.status, StatusCode::UNAUTHORIZED);

    for (page, name, cleared) in [
        (&start, flow_name, false),
        (&completed, flow_name, true),
        (&completed, session_name, false),
        (&out, session_name, true),
    ] {
        let value = page.set_cookie(name).expect("cookie");
        let attributes: Vec<_> = value.split(';').skip(1).map(str::trim).collect();
        for attribute in ["HttpOnly", "SameSite=Lax", "Path=/"] {
            assert!(attributes.contains(&attribute), "{name} needs {attribute}");
        }
        assert!(!attributes.contains(&"Secure"));
        assert!(!attributes
            .iter()
            .any(|attribute| attribute.starts_with("Domain=")));
        assert_eq!(attributes.contains(&"Max-Age=0"), cleared);
        assert!(page.set_cookie(SESSION_COOKIE).is_none());
        assert!(page.set_cookie(FLOW_COOKIE).is_none());
    }
}

#[tokio::test]
async fn the_authorization_request_carries_the_flow_the_service_promises() {
    let harness = Harness::start().await;
    let start = harness.start_sign_in("/apply/").await;
    assert_eq!(start.status, StatusCode::FOUND);
    let location = url::Url::parse(start.location()).expect("location");
    let query: std::collections::HashMap<_, _> = location.query_pairs().into_owned().collect();
    assert_eq!(query["response_type"], "code");
    assert_eq!(query["client_id"], CITIZEN_CLIENT);
    assert_eq!(
        query["redirect_uri"],
        format!("{}/session/callback", harness.public)
    );
    assert_eq!(query["code_challenge_method"], "S256");
    assert_eq!(query["resource"], PERSON_AUDIENCE);
    assert_eq!(query["scope"], "openid registry:read");
    assert!(!query.contains_key("prompt"));
    let flow = start.set_cookie(FLOW_COOKIE).expect("flow cookie");
    for attribute in ["HttpOnly", "SameSite=Lax", "Path=/", "Max-Age=600"] {
        assert!(flow.contains(attribute), "{attribute}");
    }
}

#[tokio::test]
async fn a_staff_member_signs_in_in_two_hops_and_each_route_gets_its_own_audience() {
    let harness = Harness::start().await;
    let staff = harness.sign_in("/staff/queue", "staff-a").await;
    assert_eq!(staff.hops, 2);
    assert_eq!(harness.issuer.authorize_calls(), 2);

    let registry = harness
        .check("GET", "/api/registry/records", Some(&staff.cookie))
        .await;
    assert_eq!(audience_of(&bearer(&registry)), PERSON_AUDIENCE);
    let casework = harness
        .check("GET", "/api/casework/cases", Some(&staff.cookie))
        .await;
    assert_eq!(audience_of(&bearer(&casework)), CASEWORK_AUDIENCE);

    let citizen = harness.sign_in("/apply/", "citizen-a").await;
    let refused = harness
        .check("GET", "/api/casework/cases", Some(&citizen.cookie))
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert!(refused.marked());
}

fn move_documents_to_their_own_audience(document: String) -> String {
    let edited = document.replace(
        "prefix: /api/documents/\n    audience: person",
        &format!("prefix: /api/documents/\n    audience: {DOCUMENTS_AUDIENCE}"),
    );
    assert_ne!(edited, document, "the documents module line changed");
    edited
}

#[tokio::test]
async fn moving_one_module_to_its_own_audience_adds_a_hop_and_changes_nothing_else() {
    let harness = Harness::start_with(Options {
        edit: Box::new(move_documents_to_their_own_audience),
        ..Options::default()
    })
    .await;
    let citizen = harness.sign_in("/apply/", "citizen-a").await;
    let staff = harness.sign_in("/staff/", "staff-a").await;
    assert_eq!(citizen.hops, 2);
    assert_eq!(staff.hops, 3);

    let documents = harness
        .check("GET", "/api/documents/files", Some(&citizen.cookie))
        .await;
    assert_eq!(documents.status, StatusCode::OK);
    assert_eq!(audience_of(&bearer(&documents)), DOCUMENTS_AUDIENCE);
    let registry = harness
        .check("GET", "/api/registry/records", Some(&citizen.cookie))
        .await;
    assert_eq!(audience_of(&bearer(&registry)), PERSON_AUDIENCE);
    assert!(registry.header("set-cookie").is_none());
    assert_eq!(
        harness
            .check("GET", "/api/registry/records", None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert!(citizen
        .page
        .set_cookie(SESSION_COOKIE)
        .expect("cookie")
        .contains("HttpOnly"));
}

#[tokio::test]
async fn a_later_hop_naming_another_subject_opens_no_session_and_revokes_the_first_token() {
    let harness = Harness::start().await;
    let start = harness.start_sign_in("/staff/").await;
    let flow = start.cookie_pair(FLOW_COOKIE).expect("flow");
    let callback = harness.authorize_as(start.location(), "staff-a").await;
    let second = harness.callback(&callback, Some(&flow)).await;
    assert_eq!(second.status, StatusCode::FOUND);
    let flow = second.cookie_pair(FLOW_COOKIE).expect("next flow");
    let callback = harness
        .authorize_as(second.location(), "someone-else")
        .await;
    let refused = harness.callback(&callback, Some(&flow)).await;

    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(refused.set_cookie(SESSION_COOKIE).is_none());
    assert!(refused.marked());
    harness.issuer.wait_live_families(0).await;
    assert!(harness.issuer.revoke_calls() >= 2);
    let flow_cleared = refused.set_cookie(FLOW_COOKIE).expect("flow cleared");
    assert!(flow_cleared.contains("Max-Age=0"));
    assert!(refused.body.contains("/session/sign-in?return=%2Fstaff%2F"));
}

#[tokio::test]
async fn every_callback_refusal_consumes_the_flow() {
    let harness = Harness::start().await;

    // A replayed callback.
    let start = harness.start_sign_in("/apply/").await;
    let flow = start.cookie_pair(FLOW_COOKIE).expect("flow");
    let callback = harness.authorize_as(start.location(), "citizen-a").await;
    assert_eq!(
        harness.callback(&callback, Some(&flow)).await.status,
        StatusCode::OK
    );
    assert_eq!(
        harness.callback(&callback, Some(&flow)).await.status,
        StatusCode::BAD_REQUEST
    );

    type Tamper = Box<dyn Fn(&url::Url) -> url::Url>;
    let tampered: [(&str, Tamper); 5] = [
        (
            "wrong state",
            Box::new(|url| replace(url, "state", Some("wrong"))),
        ),
        (
            "wrong iss",
            Box::new(|url| replace(url, "iss", Some("http://other.example"))),
        ),
        ("missing iss", Box::new(|url| replace(url, "iss", None))),
        (
            "an error",
            Box::new(|url| replace(url, "error", Some("access_denied"))),
        ),
        ("no code", Box::new(|url| replace(url, "code", None))),
    ];
    for (name, tamper) in tampered {
        let start = harness.start_sign_in("/apply/").await;
        let flow = start.cookie_pair(FLOW_COOKIE).expect("flow");
        let callback = harness.authorize_as(start.location(), "citizen-a").await;
        let altered = tamper(&url::Url::parse(&callback).expect("callback"));
        let refused = harness.callback(altered.as_str(), Some(&flow)).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{name}");
        assert!(refused.set_cookie(SESSION_COOKIE).is_none(), "{name}");
        assert!(refused.marked(), "{name}");
        // The genuine callback no longer works: the flow was consumed.
        let again = harness.callback(&callback, Some(&flow)).await;
        assert_eq!(again.status, StatusCode::BAD_REQUEST, "{name}");
    }

    // A token answer without a refresh token cannot hold a session.
    harness.issuer.omit_refresh_tokens(true);
    let refused = harness.sign_in_attempt("/apply/", "citizen-a").await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(refused.set_cookie(SESSION_COOKIE).is_none());
    harness.issuer.omit_refresh_tokens(false);
}

fn replace(url: &url::Url, name: &str, value: Option<&str>) -> url::Url {
    let mut result = url.clone();
    let kept: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(key, _)| key != name)
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    result.set_query(None);
    {
        let mut pairs = result.query_pairs_mut();
        for (key, existing) in kept {
            pairs.append_pair(&key, &existing);
        }
        if let Some(value) = value {
            pairs.append_pair(name, value);
        }
    }
    result
}

#[tokio::test]
async fn sign_out_revokes_every_token_and_ends_the_session() {
    let harness = Harness::start().await;
    let staff = harness.sign_in("/staff/", "staff-a").await;
    let issued = harness.issuer.issued_refresh_tokens();
    assert_eq!(issued.len(), 2);
    let copy = staff.cookie.clone();

    let out = harness
        .sign_out(Some(&staff.cookie), &[("origin", harness.public.as_str())])
        .await;
    assert_eq!(out.status, StatusCode::SEE_OTHER);
    let location = url::Url::parse(out.location()).expect("location");
    assert!(location
        .as_str()
        .starts_with(&format!("{}/logout", harness.issuer.origin())));
    let names: Vec<String> = location
        .query_pairs()
        .map(|(name, _)| name.into_owned())
        .collect();
    assert!(names.contains(&"client_id".to_owned()));
    assert!(names.contains(&"post_logout_redirect_uri".to_owned()));
    assert!(!names.contains(&"id_token_hint".to_owned()));
    assert!(out
        .set_cookie(SESSION_COOKIE)
        .expect("cleared")
        .contains("Max-Age=0"));

    harness.issuer.wait_live_families(0).await;
    for (client, token) in issued {
        assert_eq!(client, STAFF_CLIENT);
        assert_eq!(
            harness.issuer.try_refresh(&client, &token).await,
            StatusCode::BAD_REQUEST
        );
    }
    let after = harness
        .check("GET", "/api/registry/records", Some(&copy))
        .await;
    assert_eq!(after.status, StatusCode::UNAUTHORIZED);
    assert!(after.marked());
    assert_eq!(
        harness.get("/session/me", Some(&copy)).await.status,
        StatusCode::UNAUTHORIZED
    );
    harness.get("/session/signed-out", None).await;
}

#[tokio::test]
async fn sign_out_without_a_session_clears_the_cookie_and_lands_on_the_signed_out_page() {
    let harness = Harness::start().await;
    let out = harness.sign_out(None, &[("registry-client", "page")]).await;
    assert_eq!(out.status, StatusCode::SEE_OTHER);
    assert_eq!(out.location(), "/session/signed-out");
    let page = harness.get("/session/signed-out", None).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("You have signed out successfully."));
    assert!(page.body.contains("Sign in again or choose another role."));
    let sign_in = "/session/sign-in?return=%2Fapply%2F";
    assert!(page
        .body
        .contains(&format!("href=\"{sign_in}\">Return to service</a>")));
    assert_eq!(harness.get(sign_in, None).await.status, StatusCode::FOUND);
    assert!(page.body.contains("<style>"));
    assert!(page
        .header("content-security-policy")
        .is_some_and(|policy| policy.contains("style-src 'sha256-")));
    assert!(!page.body.contains("<script"));
    assert!(!page.body.contains(" style="));
    assert!(!page.marked());
}

#[tokio::test]
async fn signed_out_link_returns_to_a_signed_page_when_the_first_page_is_public() {
    let harness = Harness::start_with(Options {
        edit: Box::new(|document| {
            document.replacen(
                "pages:\n",
                "pages:\n  - prefix: /public/\n    public: true\n",
                1,
            )
        }),
        ..Options::default()
    })
    .await;
    let page = harness.get("/session/signed-out", None).await;
    assert_eq!(page.status, StatusCode::OK);
    let sign_in = "/session/sign-in?return=%2Fapply%2F";
    assert!(page
        .body
        .contains(&format!("href=\"{sign_in}\">Return to service</a>")));
    assert_eq!(harness.get(sign_in, None).await.status, StatusCode::FOUND);
}

#[tokio::test]
async fn sign_out_from_a_foreign_origin_is_refused_and_the_session_survives() {
    let harness = Harness::start().await;
    let citizen = harness.sign_in("/apply/", "citizen-a").await;
    for headers in [
        vec![("origin", "https://evil.example")],
        vec![
            ("registry-client", "page"),
            ("origin", "https://evil.example"),
        ],
        vec![
            ("registry-client", "page"),
            ("sec-fetch-site", "cross-site"),
        ],
        vec![
            ("origin", harness.public.as_str()),
            ("sec-fetch-site", "same-site"),
        ],
        vec![],
    ] {
        let refused = harness.sign_out(Some(&citizen.cookie), &headers).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{headers:?}");
        assert_eq!(refused.json()["code"], "session.refused");
        assert!(refused.marked());
    }
    assert_eq!(
        harness
            .get("/session/me", Some(&citizen.cookie))
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(harness.issuer.live_families(), 1);
}

#[tokio::test]
async fn the_return_path_grammar_refuses_everything_but_a_page_path() {
    let harness = Harness::start().await;
    for refused in [
        "https://evil.example/apply/",
        "//evil.example/apply/",
        "/api/registry/records",
        "/elsewhere/",
        "/apply/../staff/",
        "/apply/./x",
        "/apply//x",
        "/apply/%2Fx",
        "/apply/%5Cx",
        "/apply/%2e%2e/x",
        "/apply\\x",
        "apply/",
        "",
    ] {
        let page = harness.start_sign_in(refused).await;
        assert_eq!(page.status, StatusCode::BAD_REQUEST, "{refused:?}");
        assert!(page.marked(), "{refused:?}");
    }
    let long = format!("/apply/{}", "a".repeat(2048));
    assert_eq!(
        harness.start_sign_in(&long).await.status,
        StatusCode::BAD_REQUEST
    );
    for query in [
        "",
        "?other=%2Fapply%2F",
        "?return=%2Fapply%2F&return=%2Fapply%2F",
        "?return=%2Fapply%2F&extra=1",
    ] {
        let page = harness.get(&format!("/session/sign-in{query}"), None).await;
        assert_eq!(page.status, StatusCode::BAD_REQUEST, "{query:?}");
    }
    assert_eq!(harness.issuer.authorize_calls(), 0);
    // A page path with a query is accepted: the check sends it back that way.
    assert_eq!(
        harness.start_sign_in("/apply/form?step=2").await.status,
        StatusCode::FOUND
    );
}

#[tokio::test]
async fn the_two_listeners_serve_only_their_own_routes() {
    let harness = Harness::start().await;
    let on_public = harness.get("/check/api/registry/records", None).await;
    assert_eq!(on_public.status, StatusCode::NOT_FOUND);
    assert!(on_public.marked());
    assert_eq!(
        on_public.header("content-type"),
        Some("application/problem+json")
    );
    let unknown = harness.get("/nowhere", None).await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert!(unknown.marked());
    assert_eq!(unknown.header("cache-control"), Some("no-store"));

    let on_check = harness
        .http
        .get(format!("{}/session/me", harness.check))
        .send()
        .await
        .expect("response");
    assert_ne!(on_check.status(), reqwest::StatusCode::OK);
    let page = support::page(on_check).await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
}

/// Several renewals in a row, with the real token client against an issuer
/// that rotates every refresh token and revokes the family of a reused one:
/// each renewal presents the token the last one returned, so no family dies.
#[tokio::test]
async fn five_parallel_checks_in_the_renewal_window_make_one_refresh_and_later_renewals_work() {
    let harness = Harness::start_with(Options {
        edit: Box::new(|document| {
            document.replace("\nsession:\n", "\nsession:\n  renewBeforeSeconds: 10\n")
        }),
        ..Options::default()
    })
    .await;
    // A 4 second token is renewed with 2 seconds left, half its lifetime.
    harness.issuer.set_access_lifetime(4);
    let citizen = harness.sign_in("/apply/", "citizen-a").await;
    tokio::time::sleep(Duration::from_millis(2100)).await;

    let one = || harness.check("GET", "/api/registry/records", Some(&citizen.cookie));
    let (a, b, c, d, e) = tokio::join!(one(), one(), one(), one(), one());
    let replies = [a, b, c, d, e];
    assert!(replies.iter().all(|reply| reply.status == StatusCode::OK));
    // One check renews. The others, whose token is still valid, use it at once.
    assert_eq!(harness.issuer.refresh_calls(), 1);
    let tokens: std::collections::HashSet<String> = replies.iter().map(bearer).collect();
    assert!(tokens.len() <= 2);

    for round in 2..=4 {
        tokio::time::sleep(Duration::from_millis(2100)).await;
        let reply = one().await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(harness.issuer.refresh_calls(), round);
    }
    assert_eq!(harness.issuer.live_families(), 1);
}

#[tokio::test]
async fn the_browsers_cookie_header_stays_small() {
    let harness = Harness::start().await;
    let staff = harness.sign_in("/staff/", "staff-a").await;
    let another = harness.start_sign_in("/staff/").await;
    let flow = another.cookie_pair(FLOW_COOKIE).expect("a flow cookie");
    // Both cookies travel on every call. The bound counts both host-only
    // names, both 256-bit values in base64url and their separators.
    let header = format!("{}; {flow}", staff.cookie);
    assert!(header.len() <= 135, "{} bytes", header.len());
}

fn long_base64url_run(text: &str) -> bool {
    let mut run = 0;
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' {
            run += 1;
            if run >= 40 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

#[tokio::test]
async fn no_public_body_carries_a_token() {
    let harness = Harness::start().await;
    let citizen = harness.sign_in("/apply/", "citizen-a").await;
    let mut bodies = vec![citizen.page.body.clone()];
    bodies.push(harness.get("/session/me", Some(&citizen.cookie)).await.body);
    bodies.push(harness.get("/session/me", None).await.body);
    bodies.push(harness.get("/session/signed-out", None).await.body);
    bodies.push(harness.get("/nowhere", None).await.body);
    bodies.push(harness.start_sign_in("/nowhere").await.body);
    bodies.push(
        harness
            .sign_out(Some(&citizen.cookie), &[("origin", "https://evil.example")])
            .await
            .body,
    );
    let start = harness.start_sign_in("/apply/").await;
    let flow = start.cookie_pair(FLOW_COOKIE).expect("flow");
    let callback = harness.authorize_as(start.location(), "citizen-a").await;
    let altered = replace(
        &url::Url::parse(&callback).expect("url"),
        "state",
        Some("wrong"),
    );
    bodies.push(harness.callback(altered.as_str(), Some(&flow)).await.body);
    for body in bodies {
        assert!(!body.contains("eyJ"), "{body}");
        assert!(!long_base64url_run(&body), "{body}");
    }
}

#[tokio::test]
async fn an_audit_write_failure_at_sign_in_leaves_no_session() {
    let sink = AuditSink::default();
    sink.fail_after(0);
    let harness = Harness::start_with(Options {
        audit_sink: Some(sink.clone()),
        ..Options::default()
    })
    .await;
    let refused = harness.sign_in_attempt("/apply/", "citizen-a").await;
    assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(refused.set_cookie(SESSION_COOKIE).is_none());
    harness.issuer.wait_live_families(0).await;
}

#[tokio::test]
async fn the_audit_names_pseudonyms_actions_and_outcomes_never_a_subject() {
    let sink = AuditSink::default();
    let harness = Harness::start_with(Options {
        audit_sink: Some(sink.clone()),
        ..Options::default()
    })
    .await;
    let citizen = harness.sign_in("/apply/", "citizen-subject-canary").await;
    // A check is never audited.
    harness
        .check("GET", "/api/registry/records", Some(&citizen.cookie))
        .await;
    harness
        .sign_out(
            Some(&citizen.cookie),
            &[("origin", harness.public.as_str())],
        )
        .await;
    let text = sink.text();
    assert!(!text.contains("citizen-subject-canary"));
    assert!(text.contains("\"action\":\"sign-in\""));
    assert!(text.contains("\"action\":\"sign-out\""));
    assert!(text.contains("principalPseudonym"));
    assert_eq!(text.matches("\"phase\":\"request\"").count(), 2, "{text}");
}

#[tokio::test]
async fn a_refused_renewal_ends_the_session_and_is_audited() {
    let sink = AuditSink::default();
    let harness = Harness::start_with(Options {
        audit_sink: Some(sink.clone()),
        ..Options::default()
    })
    .await;
    // A 4 second token is due for renewal at half its lifetime.
    harness.issuer.set_access_lifetime(4);
    let citizen = harness.sign_in("/apply/", "citizen-a").await;
    harness.issuer.set_access_lifetime(600);
    // The refresh token is spent elsewhere, so the issuer revokes the family.
    let (client, token) = harness.issuer.issued_refresh_tokens().remove(0);
    assert_eq!(
        harness.issuer.try_refresh(&client, &token).await,
        StatusCode::OK
    );
    tokio::time::sleep(Duration::from_millis(2300)).await;
    let reply = harness
        .check("GET", "/api/registry/records", Some(&citizen.cookie))
        .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert!(sink.text().contains("session-ended"));
}

#[tokio::test]
async fn a_module_route_never_answers_a_redirect() {
    let harness = Harness::start().await;
    let citizen = harness.sign_in("/apply/", "citizen-a").await;
    for cookie in [None, Some(citizen.cookie.as_str())] {
        for path in [
            "/api/registry/records",
            "/api/casework/cases",
            "/api/documents/files",
        ] {
            for method in ["GET", "POST", "PUT", "DELETE"] {
                let reply = harness.check(method, path, cookie).await;
                assert!(
                    !reply.status.is_redirection(),
                    "{method} {path}: {}",
                    reply.status
                );
                if reply.status != StatusCode::OK {
                    assert!(reply.marked());
                }
            }
        }
    }
    // A page without a session is the one place a redirect is right.
    let page = harness.check("GET", "/apply/", None).await;
    assert_eq!(page.status, StatusCode::FOUND);
    assert!(page.marked());
}

#[tokio::test]
async fn the_sign_in_rate_limit_throttles_the_start() {
    let harness = Harness::start_with(Options {
        extra_document: "rateLimits:\n  globalSignIn:\n    requestsPerMinute: 1\n    burst: 1\n"
            .to_owned(),
        ..Options::default()
    })
    .await;
    assert_eq!(
        harness.start_sign_in("/apply/").await.status,
        StatusCode::FOUND
    );
    let throttled = harness.start_sign_in("/apply/").await;
    assert_eq!(throttled.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(throttled.header("retry-after").is_some());
    assert!(throttled.marked());
}

#[tokio::test]
async fn global_public_and_global_sign_in_rate_limits_are_isolated() {
    // 1. Exhausting globalSignIn leaves public pages and public functions admitted.
    let harness = Harness::start_with(Options {
        functions: true,
        service_identity: true,
        edit: Box::new(|text| {
            let service_id = "functions:\n  serviceId: permits\n";
            assert!(
                text.contains(service_id),
                "fixture must declare functions.serviceId"
            );
            text.replace(
                service_id,
                "functions:\n  serviceId: permits\n  serviceIdentities:\n    - {role: lookup, clientId: permits-functions-lookup, signingKeyRef: secret:file/lookup-key}\n",
            )
            .replace(
                "  entries:\n",
                "  entries:\n    browse:\n      prefix: /api/functions/browse\n      callers: {public: {}}\n      asService: {role: lookup, products: [{product: permits, module: breg}]}\n",
            )
            .replace("pages:\n", "pages:\n  - prefix: /find/\n    public: true\n")
        }),
        extra_document:
            "rateLimits:\n  globalSignIn:\n    requestsPerMinute: 1\n    burst: 1\n  globalPublic:\n    requestsPerMinute: 1\n    burst: 2\n"
                .to_owned(),
        ..Options::default()
    })
    .await;
    assert_eq!(
        harness.start_sign_in("/apply/").await.status,
        StatusCode::FOUND
    );
    assert_eq!(
        harness.start_sign_in("/apply/").await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        harness.check("GET", "/find/page", None).await.status,
        StatusCode::OK
    );
    assert_eq!(
        harness
            .check("GET", "/api/functions/browse", None)
            .await
            .status,
        StatusCode::OK
    );
    let public_limited = harness.check("GET", "/find/page", None).await;
    assert_eq!(public_limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(public_limited.json()["code"], "session.rate-limited");

    // 2. Inverse: exhausting globalPublic leaves sign-in starts admitted.
    let inverse = Harness::start_with(Options {
        edit: Box::new(|text| {
            text.replace("pages:\n", "pages:\n  - prefix: /find/\n    public: true\n")
        }),
        extra_document:
            "rateLimits:\n  globalPublic:\n    requestsPerMinute: 1\n    burst: 1\n  globalSignIn:\n    requestsPerMinute: 1\n    burst: 1\n"
                .to_owned(),
        ..Options::default()
    })
    .await;
    assert_eq!(
        inverse.check("GET", "/find/page", None).await.status,
        StatusCode::OK
    );
    assert_eq!(
        inverse.check("GET", "/find/page", None).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        inverse.start_sign_in("/apply/").await.status,
        StatusCode::FOUND
    );
    assert_eq!(
        inverse.start_sign_in("/apply/").await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn the_per_person_limit_applies_to_sign_in() {
    let harness = Harness::start_with(Options {
        extra_document: "rateLimits:\n  perPerson:\n    requestsPerMinute: 1\n    burst: 1\n"
            .to_owned(),
        ..Options::default()
    })
    .await;
    harness.sign_in("/apply/", "citizen-a").await;
    let throttled = harness.sign_in_attempt("/apply/", "citizen-a").await;
    assert_eq!(throttled.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(throttled.set_cookie(SESSION_COOKIE).is_none());
    // Another person is not affected.
    harness.sign_in("/apply/", "citizen-b").await;
}

#[tokio::test]
async fn every_public_path_the_gateway_routes_is_served_and_its_headers_agree() {
    let harness = Harness::start().await;
    for path in registry_session::gateway::PUBLIC_PATHS {
        let page = harness.get(path, None).await;
        assert_ne!(page.status, StatusCode::NOT_FOUND, "{path}");
    }
    assert_eq!(
        registry_session::gateway::AUTHORIZATION_HEADER,
        axum::http::header::AUTHORIZATION.as_str()
    );
    let citizen = harness.sign_in("/apply/", "citizen-a").await;
    let allowed = harness
        .check("GET", "/api/registry/records", Some(&citizen.cookie))
        .await;
    assert!(allowed
        .header(registry_session::gateway::AUTHORIZATION_HEADER)
        .is_some());
}

#[tokio::test]
async fn acting_for_is_served_by_public_listener_and_routed_by_generated_gateway() {
    let harness = Harness::start().await;

    // Session's public listener owns PUT and DELETE /session/acting-for, answers
    // 405 for other methods on that exact path, and rejects neighboring paths.
    for method in ["PUT", "DELETE"] {
        let refused = harness
            .public_request(method, "/session/acting-for", None, &[], None)
            .await;
        assert_eq!(
            refused.status,
            StatusCode::FORBIDDEN,
            "{method} /session/acting-for without origin should reach Session, not 404"
        );
        assert_eq!(refused.json()["code"], "session.refused");
        assert!(refused.marked());
    }
    for method in ["GET", "POST"] {
        let wrong_method = harness
            .public_request(method, "/session/acting-for", None, &[], None)
            .await;
        assert_eq!(
            wrong_method.status,
            StatusCode::METHOD_NOT_ALLOWED,
            "{method} /session/acting-for"
        );
        assert_eq!(
            wrong_method.json()["code"],
            "session.method-not-allowed",
            "{method} /session/acting-for"
        );
        assert!(wrong_method.marked(), "{method} /session/acting-for");
    }

    for neighbor in [
        "/session/acting-for/",
        "/session/acting-for/other",
        "/session/acting-for-extra",
        "/session/unknown",
    ] {
        let missing = harness.get(neighbor, None).await;
        assert_eq!(missing.status, StatusCode::NOT_FOUND, "{neighbor}");
        assert_eq!(missing.json()["code"], "session.not-found", "{neighbor}");
        assert!(missing.marked(), "{neighbor}");
    }

    // Connect the served public listener path to the gateway's exact-route set;
    // generated Envoy route matching, neighbor 404s, and policy parity are
    // verified in gateway::tests.
    assert!(
        registry_session::gateway::PUBLIC_PATHS.contains(&"/session/acting-for"),
        "gateway PUBLIC_PATHS must include /session/acting-for"
    );
}

/// The process-wide log buffer. A subscriber installed for the whole process
/// keeps every callsite enabled, so what a test asserts on does not depend on
/// which tests ran beside it. The values a test asserts the logs lack are
/// random per test, so other tests' lines cannot match them.
fn captured_logs() -> String {
    static BUFFER: std::sync::OnceLock<std::sync::Arc<std::sync::Mutex<Vec<u8>>>> =
        std::sync::OnceLock::new();
    #[derive(Clone)]
    struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Sink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("sink").extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buffer = BUFFER.get_or_init(|| {
        let buffer = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Sink(buffer.clone());
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || sink.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber).expect("one global subscriber");
        buffer
    });
    String::from_utf8(buffer.lock().expect("logs").clone()).expect("utf8")
}

#[tokio::test]
async fn no_log_line_carries_a_cookie_a_token_a_code_a_state_or_a_secret() {
    captured_logs();
    let harness = Harness::start().await;
    // A complete sign-in, keeping the callback so its code and state are known.
    let start = harness.start_sign_in("/apply/").await;
    let flow = start
        .cookie_pair(support::FLOW_COOKIE)
        .expect("flow cookie");
    let callback = harness.authorize_as(start.location(), "citizen-a").await;
    let query: std::collections::HashMap<String, String> = url::Url::parse(&callback)
        .expect("callback url")
        .query_pairs()
        .into_owned()
        .collect();
    let done = harness.callback(&callback, Some(&flow)).await;
    assert_eq!(done.status, StatusCode::OK);
    let cookie = done.cookie_pair(SESSION_COOKIE).expect("session cookie");
    let session_value = cookie.split_once('=').expect("pair").1.to_owned();
    let allowed = harness
        .check("GET", "/api/registry/records", Some(&cookie))
        .await;
    let access = bearer(&allowed);
    // Refusals and a replayed callback exercise the warning paths.
    harness.callback(&callback, Some(&flow)).await;
    harness
        .check("GET", "/api/casework/tasks", Some(&cookie))
        .await;
    harness.get("/session/me", Some(&cookie)).await;
    harness
        .sign_out(Some(&cookie), &[("origin", &harness.public)])
        .await;

    // Sign-out queued its revocations: let them finish and log first.
    harness.issuer.wait_live_families(0).await;
    let text = captured_logs();
    assert!(!text.is_empty(), "the service logs something");
    let mut secrets = vec![
        session_value,
        access,
        harness.citizen_secret.clone(),
        harness.staff_secret.clone(),
    ];
    secrets.extend(query.get("code").cloned());
    secrets.extend(query.get("state").cloned());
    secrets.extend(
        harness
            .issuer
            .issued_refresh_tokens()
            .into_iter()
            .map(|(_, token)| token),
    );
    secrets.push(
        flow.trim_start_matches(&format!("{FLOW_COOKIE}="))
            .to_owned(),
    );
    secrets.extend(
        harness
            .issuer
            .authorize_log()
            .iter()
            .filter_map(|request| request.get("state").cloned()),
    );
    for secret in secrets {
        assert!(!secret.is_empty());
        assert!(!text.contains(&secret), "a log line carries a secret value");
    }
}

use registry_platform_oidc::call_context::{
    ACTING_FOR_ACTOR_HEADER, ACTING_FOR_HEADER, TXN_TOKEN_HEADER,
};
use registry_session::wire::ProblemKind;

const SYNTHETIC_PARTY_ONE: &str = "00000000-0000-4000-8000-000000000001";
const SYNTHETIC_PARTY_TWO: &str = "00000000-0000-4000-8000-000000000002";
const CHOICE_ONE: ActingFor<'static> = ActingFor::Chosen(PERSON_AUDIENCE, SYNTHETIC_PARTY_ONE);
const CHOICE_TWO: ActingFor<'static> = ActingFor::Chosen(PERSON_AUDIENCE, SYNTHETIC_PARTY_TWO);
const SESSION_ACTING_FOR_INVALID_CODE: &str = "session.acting-for-invalid";
const SESSION_ACTING_FOR_INVALID_TYPE: &str =
    "https://id.registrystack.org/problems/registry-platform/session/acting-for-invalid";

type Header<'a> = (&'a str, &'a str);

#[derive(Clone, Copy)]
enum ActingFor<'a> {
    AbsentOrNull,
    Null,
    Chosen(&'a str, &'a str),
}

struct ChoiceStep<'a>(
    &'a str,
    &'a str,
    Option<&'a str>,
    &'a [Header<'a>],
    [ActingFor<'a>; 2],
);

struct ActingForEnv {
    harness: Harness,
    cookie: String,
}

impl ActingForEnv {
    async fn start(functions: bool) -> Self {
        Self::start_with(functions, "citizen-a", None).await
    }

    async fn start_with(functions: bool, subject: &str, audit_sink: Option<AuditSink>) -> Self {
        Self::start_options(
            Options {
                functions,
                audit_sink,
                ..Options::default()
            },
            subject,
        )
        .await
    }

    async fn start_options(options: Options, subject: &str) -> Self {
        let harness = Harness::start_with(options).await;
        let cookie = harness.sign_in("/apply/", subject).await.cookie;
        Self { harness, cookie }
    }

    async fn seeded() -> Self {
        Self::seeded_with(None).await
    }

    async fn seeded_with(audit_sink: Option<AuditSink>) -> Self {
        let env = Self::start_with(true, "citizen-a", audit_sink).await;
        let body = acting_for_json(PERSON_AUDIENCE, SYNTHETIC_PARTY_ONE);
        let seeded = env
            .send(Some(&env.cookie), &env.origin(), Some(&body))
            .await;
        assert_acting_for_mutation_ok(&seeded, "seed prior choice");
        env.assert_me(&env.cookie, CHOICE_ONE, "seeded choice")
            .await;
        env
    }

    fn origin(&self) -> [Header<'_>; 1] {
        [("origin", self.harness.public.as_str())]
    }

    fn issuer_counts(&self) -> (u64, u64, u64) {
        (
            self.harness.issuer.authorize_calls(),
            self.harness.issuer.token_calls(),
            self.harness.issuer.refresh_calls(),
        )
    }

    async fn send(
        &self,
        cookie: Option<&str>,
        extra: &[Header<'_>],
        body: Option<&str>,
    ) -> support::Page {
        if let Some(body) = body {
            let headers: Vec<_> = std::iter::once(("content-type", "application/json"))
                .chain(extra.iter().copied())
                .collect();
            self.harness
                .public_request("PUT", ACTING_FOR_PATH, cookie, &headers, Some(body))
                .await
        } else {
            self.harness
                .public_request("DELETE", ACTING_FOR_PATH, cookie, extra, None)
                .await
        }
    }

    async fn assert_me(&self, cookie: &str, expected: ActingFor<'_>, label: &str) {
        let me = self.harness.get("/session/me", Some(cookie)).await;
        assert_eq!(me.status, StatusCode::OK, "{label}: /session/me status");
        assert!(!me.marked(), "{label}: /session/me should not be marked");
        let body: serde_json::Value = serde_json::from_str(&me.body)
            .unwrap_or_else(|_| panic!("{label}: expected JSON /session/me body"));
        match (expected, body.get("actingFor")) {
            (ActingFor::AbsentOrNull, None) => {}
            (ActingFor::AbsentOrNull | ActingFor::Null, Some(value)) => {
                assert!(value.is_null(), "{label}: expected actingFor to be null");
            }
            (ActingFor::Null | ActingFor::Chosen(..), None) => {
                panic!("{label}: /session/me missing actingFor member");
            }
            (ActingFor::Chosen(register, party), Some(value)) => {
                let object = value
                    .as_object()
                    .unwrap_or_else(|| panic!("{label}: expected actingFor object"));
                assert_eq!(
                    object.len(),
                    2,
                    "{label}: expected exactly register and party"
                );
                assert!(
                    object.get("register").and_then(serde_json::Value::as_str) == Some(register),
                    "{label}: actingFor register did not match"
                );
                assert!(
                    object.get("party").and_then(serde_json::Value::as_str) == Some(party),
                    "{label}: actingFor party did not match"
                );
            }
        }
    }

    async fn assert_refused(
        &self,
        cookie: Option<&str>,
        headers: &[Header<'_>],
        kind: ProblemKind,
        preserve: Option<ActingFor<'_>>,
        label: &str,
    ) {
        let switch_body = acting_for_json(PERSON_AUDIENCE, SYNTHETIC_PARTY_TWO);
        for (verb, payload) in [("put", Some(switch_body.as_str())), ("delete", None)] {
            let response = self.send(cookie, headers, payload).await;
            assert_problem_kind(&response, kind, &format!("{verb} {label}"));
            if let (Some(cookie), Some(choice)) = (cookie, preserve) {
                self.assert_me(cookie, choice, &format!("{verb} {label} preserves choice"))
                    .await;
            }
        }
    }
}

fn assert_marked_problem(
    page: &support::Page,
    status: StatusCode,
    code: &str,
    problem_type: &str,
    label: &str,
) {
    assert_eq!(page.status, status, "{label}: unexpected status");
    assert!(page.marked(), "{label}: expected session answer marker");
    assert!(
        page.header("content-type") == Some("application/problem+json"),
        "{label}: unexpected content-type"
    );
    assert!(
        page.header("cache-control") == Some("no-store"),
        "{label}: unexpected cache-control"
    );
    let body: serde_json::Value = serde_json::from_str(&page.body)
        .unwrap_or_else(|_| panic!("{label}: expected JSON problem body"));
    assert_eq!(
        body.get("code").and_then(serde_json::Value::as_str),
        Some(code),
        "{label}: unexpected problem code"
    );
    assert!(
        body.get("type").and_then(serde_json::Value::as_str) == Some(problem_type),
        "{label}: unexpected problem type"
    );
}

fn assert_problem_kind(page: &support::Page, kind: ProblemKind, label: &str) {
    let status = StatusCode::from_u16(kind.http_status()).expect("problem status");
    assert_marked_problem(page, status, &kind.code(), &kind.type_uri(), label);
}

#[tokio::test]
async fn choosing_a_party_without_a_context_key_is_unsupported() {
    let sink = AuditSink::default();
    let env = ActingForEnv::start_with(false, "citizen-a", Some(sink.clone())).await;
    let origin = env.origin();
    let body = acting_for_json(PERSON_AUDIENCE, SYNTHETIC_PARTY_ONE);
    let absent = ActingFor::AbsentOrNull;
    let journal_before = sink.text();

    env.assert_me(&env.cookie, absent, "no-key initial").await;
    let refused = env.send(Some(&env.cookie), &origin, Some(&body)).await;
    assert_problem_kind(&refused, ProblemKind::ActingForUnsupported, "no-key put");
    env.assert_me(&env.cookie, absent, "no-key after refused put")
        .await;
    assert!(
        sink.text() == journal_before,
        "no-key put must not write a journal entry"
    );

    let cleared = env.send(Some(&env.cookie), &origin, None).await;
    assert_acting_for_mutation_ok(&cleared, "no-key delete");
    env.assert_me(&env.cookie, absent, "no-key after delete")
        .await;
    assert!(
        sink.text() == journal_before,
        "no-key delete must not write a journal entry"
    );
}

#[tokio::test]
async fn a_person_can_choose_switch_and_clear_a_party_without_re_signing_in() {
    let env = ActingForEnv::start(true).await;
    let second = env.harness.sign_in("/apply/", "citizen-a").await.cookie;
    let before = env.issuer_counts();

    // Session never chooses automatically on sign-in.
    env.assert_me(&env.cookie, ActingFor::Null, "first before choice")
        .await;
    env.assert_me(&second, ActingFor::Null, "second before choice")
        .await;

    let origin = env.harness.public.as_str();
    let steps = [
        // Choose party one on the first session; the second session stays isolated.
        ChoiceStep(
            "choose party one",
            &env.cookie,
            Some(SYNTHETIC_PARTY_ONE),
            &[("origin", origin)],
            [CHOICE_ONE, ActingFor::Null],
        ),
        // Switch to party two using the page-header entry rule.
        ChoiceStep(
            "switch to party two",
            &env.cookie,
            Some(SYNTHETIC_PARTY_TWO),
            &[
                ("registry-client", "page"),
                ("sec-fetch-site", "same-origin"),
            ],
            [CHOICE_TWO, ActingFor::Null],
        ),
        // A choice on the second session does not affect the first session.
        ChoiceStep(
            "second choose party one",
            &second,
            Some(SYNTHETIC_PARTY_ONE),
            &[("origin", origin), ("sec-fetch-site", "same-origin")],
            [CHOICE_TWO, CHOICE_ONE],
        ),
        // Clearing the first session leaves the second session's choice intact.
        ChoiceStep(
            "first clear",
            &env.cookie,
            None,
            &[("origin", origin)],
            [ActingFor::Null, CHOICE_ONE],
        ),
        // Clearing again when no party is chosen still succeeds.
        ChoiceStep(
            "first idempotent clear",
            &env.cookie,
            None,
            &[("registry-client", "page")],
            [ActingFor::Null, CHOICE_ONE],
        ),
    ];

    for ChoiceStep(label, cookie, put_party, headers, [first_exp, second_exp]) in steps {
        let body = put_party.map(|party| acting_for_json(PERSON_AUDIENCE, party));
        let response = env.send(Some(cookie), headers, body.as_deref()).await;
        assert_acting_for_mutation_ok(&response, label);
        env.assert_me(&env.cookie, first_exp, &format!("{label} (first)"))
            .await;
        env.assert_me(&second, second_exp, &format!("{label} (second)"))
            .await;
    }

    assert_eq!(
        env.issuer_counts(),
        before,
        "party choice must not trigger authorization, token, or refresh calls"
    );
}

#[tokio::test]
async fn acting_for_enforces_sign_out_entry_rules_and_preserves_prior_choice() {
    let env = ActingForEnv::seeded().await;
    let origin = env.harness.public.as_str();
    let origin_header = env.origin();
    let evil = "https://evil.example";

    let refused_headers: [(&str, &[Header<'_>]); 7] = [
        ("foreign origin", &[("origin", evil)]),
        (
            "page header with foreign origin",
            &[("registry-client", "page"), ("origin", evil)],
        ),
        (
            "page header with cross-site fetch",
            &[
                ("registry-client", "page"),
                ("sec-fetch-site", "cross-site"),
            ],
        ),
        (
            "same origin with same-site fetch",
            &[("origin", origin), ("sec-fetch-site", "same-site")],
        ),
        ("no origin or page header", &[]),
        ("non-page client header", &[("registry-client", "other")]),
        (
            "duplicate origin headers",
            &[("origin", origin), ("origin", origin)],
        ),
    ];
    for (case, headers) in refused_headers {
        env.assert_refused(
            Some(&env.cookie),
            headers,
            ProblemKind::Refused,
            Some(CHOICE_ONE),
            case,
        )
        .await;
    }

    for method in ["GET", "POST"] {
        let disallowed = env
            .harness
            .public_request(
                method,
                ACTING_FOR_PATH,
                Some(&env.cookie),
                &origin_header,
                None,
            )
            .await;
        assert_problem_kind(
            &disallowed,
            ProblemKind::MethodNotAllowed,
            &format!("{method} {ACTING_FOR_PATH}"),
        );
    }
    env.assert_me(
        &env.cookie,
        CHOICE_ONE,
        "disallowed methods preserve choice",
    )
    .await;

    // Missing session cookie is refused with session.expired.
    env.assert_refused(
        None,
        &origin_header,
        ProblemKind::Expired,
        None,
        "without cookie",
    )
    .await;

    // An ended session cookie is also refused with session.expired.
    let signed_out = env
        .harness
        .sign_out(Some(&env.cookie), &origin_header)
        .await;
    assert_eq!(signed_out.status, StatusCode::SEE_OTHER, "sign-out status");
    env.assert_refused(
        Some(&env.cookie),
        &origin_header,
        ProblemKind::Expired,
        None,
        "after sign-out",
    )
    .await;
}

#[tokio::test]
async fn invalid_acting_for_choice_returns_bad_request_and_preserves_prior_choice() {
    let sink = AuditSink::default();
    let env = ActingForEnv::seeded_with(Some(sink.clone())).await;
    let origin = env.origin();
    let journal_before = sink.text();
    let (reg, party) = (PERSON_AUDIENCE, SYNTHETIC_PARTY_TWO);

    let invalid_bodies = [
        ("malformed json", "{not json".to_owned()),
        ("empty body", String::new()),
        ("json null", "null".to_owned()),
        (
            "missing party",
            serde_json::json!({ "register": reg }).to_string(),
        ),
        (
            "missing register",
            serde_json::json!({ "party": party }).to_string(),
        ),
        ("empty register", acting_for_json("", party)),
        ("blank register", acting_for_json("   ", party)),
        ("empty party", acting_for_json(reg, "")),
        ("non-uuid party", acting_for_json(reg, "not-a-uuid")),
        (
            "uppercase uuid party",
            acting_for_json(reg, "00000000-0000-4000-8000-00000000000A"),
        ),
        (
            "unhyphenated uuid party",
            acting_for_json(reg, "00000000000040008000000000000002"),
        ),
    ];
    for (case, body) in &invalid_bodies {
        let refused = env.send(Some(&env.cookie), &origin, Some(body)).await;
        assert_marked_problem(
            &refused,
            StatusCode::BAD_REQUEST,
            SESSION_ACTING_FOR_INVALID_CODE,
            SESSION_ACTING_FOR_INVALID_TYPE,
            case,
        );
        env.assert_me(&env.cookie, CHOICE_ONE, &format!("{case} preserves choice"))
            .await;
        assert!(
            sink.text() == journal_before,
            "{case}: invalid body must not write a journal entry"
        );
    }
}

#[tokio::test]
async fn acting_for_switch_records_previous_pair() {
    let sink = AuditSink::default();
    let subject = "citizen-party-journal-canary";
    let env = ActingForEnv::start_options(
        Options {
            functions: true,
            service_identity: true,
            audit_sink: Some(sink.clone()),
            edit: Box::new(with_register_test_modules),
            ..Options::default()
        },
        subject,
    )
    .await;
    let second_cookie = env.harness.sign_in("/apply/", subject).await.cookie;
    let origin = env.origin();

    let pair_a = (PERSON_AUDIENCE, SYNTHETIC_PARTY_ONE);
    let pair_b = (SECOND_BREG_AUDIENCE, SYNTHETIC_PARTY_TWO);
    for (label, cookie, choice) in [
        ("first set A", env.cookie.as_str(), Some(pair_a)),
        ("switch A to B", env.cookie.as_str(), Some(pair_b)),
        ("clear B", env.cookie.as_str(), None),
        ("set A after clear", env.cookie.as_str(), Some(pair_a)),
        (
            "second session first set B",
            second_cookie.as_str(),
            Some(pair_b),
        ),
    ] {
        let body = choice.map(|(register, party)| acting_for_json(register, party));
        let response = env.send(Some(cookie), &origin, body.as_deref()).await;
        assert_acting_for_mutation_ok(&response, label);
    }

    let raw = sink.text();
    let first_cookie_val = env.cookie.split_once('=').expect("first cookie pair").1;
    let second_cookie_val = second_cookie.split_once('=').expect("second cookie pair").1;
    assert_journal_redacted(
        &raw,
        &[
            ("party one UUID", SYNTHETIC_PARTY_ONE),
            ("party two UUID", SYNTHETIC_PARTY_TWO),
            ("first session cookie", first_cookie_val),
            ("second session cookie", second_cookie_val),
            ("synthetic subject", subject),
        ],
    );

    let hasher = fixture_audit_hasher();
    let expected_principal = journal_reference(
        &hasher,
        PRINCIPAL_CLASS,
        [env.harness.issuer.origin(), subject],
    );
    let ref_a = journal_reference(&hasher, ACTING_FOR_CLASS, [pair_a.0, pair_a.1]);
    let ref_b = journal_reference(&hasher, ACTING_FOR_CLASS, [pair_b.0, pair_b.1]);
    assert!(
        !ref_a.is_empty() && !ref_b.is_empty() && ref_a != ref_b,
        "acting-for references must be non-empty and distinct"
    );

    let entries = parse_journal_lines(&raw, 0, "acting-for switch journal");
    let sign_ins: Vec<_> = entries
        .iter()
        .filter(|e| e["phase"] == "response" && e["record"]["action"] == "sign-in")
        .collect();
    assert_eq!(sign_ins.len(), 2, "two sign-in responses");
    let pseudonym = sign_ins[0]["record"]["principalPseudonym"]
        .as_str()
        .filter(|v| !v.is_empty())
        .expect("sign-in response missing principalPseudonym");
    assert!(
        pseudonym == expected_principal,
        "fixture audit profile principalPseudonym mismatch"
    );
    assert!(
        sign_ins[1]["record"]["principalPseudonym"].as_str() == Some(pseudonym),
        "second session sign-in must share principalPseudonym"
    );
    let client_pseudonym = sign_ins[0]["record"]["clientPseudonym"]
        .as_str()
        .filter(|v| !v.is_empty())
        .expect("sign-in response missing clientPseudonym");

    let base = ExpectedJournalPair {
        action: "acting-for-set",
        outcome: "ok",
        reason: None,
        sign_in: "citizen",
        client_pseudonym,
        principal_pseudonym: pseudonym,
        party: Some((pair_a.0, &ref_a)),
        previous: None,
    };
    let expected = [
        base,
        ExpectedJournalPair {
            party: Some((pair_b.0, &ref_b)),
            previous: Some((pair_a.0, &ref_a)),
            ..base
        },
        ExpectedJournalPair {
            action: "acting-for-cleared",
            party: Some((pair_b.0, &ref_b)),
            ..base
        },
        base,
        ExpectedJournalPair {
            party: Some((pair_b.0, &ref_b)),
            ..base
        },
    ];
    let party: Vec<_> = entries
        .iter()
        .filter(|e| e["record"]["action"] != "sign-in")
        .collect();
    assert_eq!(party.len(), expected.len() * 2, "entry count");

    let mut correlations = std::collections::HashSet::new();
    for (i, (pair, want)) in party.chunks_exact(2).zip(expected).enumerate() {
        assert_journal_pair(
            pair[0],
            pair[1],
            &want,
            &mut correlations,
            &format!("{} #{i}", want.action),
        );
    }
}

const SECOND_BREG_AUDIENCE: &str = "https://registry-two.example/api";
const SERVICE_BREG_AUDIENCE: &str = "https://registry-service.example/api";

fn replace_once(document: &str, from: &str, to: &str, label: &str) -> String {
    assert!(document.contains(from), "fixture missing {label}");
    document.replacen(from, to, 1)
}

fn with_register_test_modules(document: String) -> String {
    let document = move_documents_to_their_own_audience(document);
    let document = replace_once(
        &document,
        "functions:\n  serviceId: permits\n",
        &format!(
            "  - id: breg-two\n    product: breg\n    prefix: /api/registry-two/\n    audience: {SECOND_BREG_AUDIENCE}\n    signIns: [staff]\n\
             \x20 - id: breg-service\n    product: breg\n    prefix: /api/registry-service/\n    audience: {SERVICE_BREG_AUDIENCE}\n    signIns: []\n\
             functions:\n  serviceId: permits\n  serviceIdentities:\n    - {{role: lookup, clientId: permits-functions-lookup, signingKeyRef: secret:file/lookup-key}}\n"
        ),
        "functions.serviceId",
    );
    replace_once(
        &document,
        "  entries:\n",
        "  entries:\n    browse:\n      prefix: /api/functions/browse\n      callers: {public: {}}\n      asService: {role: lookup, products: [{product: service-breg, module: breg-service}]}\n",
        "functions.entries",
    )
}

fn without_breg_module(document: String) -> String {
    let document = replace_once(
        &document,
        "  - id: breg\n    product: breg\n    prefix: /api/registry/\n    audience: person\n",
        "",
        "default breg module",
    );
    replace_once(
        &document,
        "{product: permits, module: breg}",
        "{product: documents, module: documents}",
        "renew breg caller module",
    )
}

#[tokio::test]
async fn acting_for_register_must_be_a_configured_breg_audience() {
    let sink = AuditSink::default();
    let env = ActingForEnv::start_options(
        Options {
            functions: true,
            service_identity: true,
            audit_sink: Some(sink.clone()),
            edit: Box::new(with_register_test_modules),
            ..Options::default()
        },
        "citizen-a",
    )
    .await;
    let no_breg_sink = AuditSink::default();
    let no_breg = ActingForEnv::start_options(
        Options {
            functions: true,
            audit_sink: Some(no_breg_sink.clone()),
            edit: Box::new(without_breg_module),
            ..Options::default()
        },
        "citizen-a",
    )
    .await;

    let origin = env.origin();
    let before_issuer = env.issuer_counts();

    let resolved = acting_for_json(PERSON_AUDIENCE, SYNTHETIC_PARTY_ONE);
    let accepted = env.send(Some(&env.cookie), &origin, Some(&resolved)).await;
    assert_acting_for_mutation_ok(&accepted, "resolved person audience");
    env.assert_me(&env.cookie, CHOICE_ONE, "resolved person audience")
        .await;

    let journal_before = sink.text();
    let trailing_slash = format!("{PERSON_AUDIENCE}/");
    let long_free_text = format!("not a configured register {}", "x".repeat(512));
    // A distinct refused Casework sourceReads.sourceAudience is unreachable in
    // a valid RuntimeConfig because source_reads validation requires it to
    // equal a configured BReg module's audience. Casework's own audience is
    // refused here instead.
    for (label, register) in [
        ("literal person", "person"),
        ("documents-only audience", DOCUMENTS_AUDIENCE),
        ("casework audience", CASEWORK_AUDIENCE),
        ("breg audience with trailing slash", trailing_slash.as_str()),
        ("unknown uri", "https://unknown.example/api"),
        ("long free text", long_free_text.as_str()),
    ] {
        let body = acting_for_json(register, SYNTHETIC_PARTY_TWO);
        let refused = env.send(Some(&env.cookie), &origin, Some(&body)).await;
        assert_problem_kind(&refused, ProblemKind::ActingForInvalid, label);
        env.assert_me(
            &env.cookie,
            CHOICE_ONE,
            &format!("{label} preserves choice"),
        )
        .await;
        assert!(
            sink.text() == journal_before,
            "{label}: rejected choice must not write a journal entry"
        );
    }

    for (label, register, party) in [
        (
            "second breg audience",
            SECOND_BREG_AUDIENCE,
            SYNTHETIC_PARTY_TWO,
        ),
        (
            "service-only breg audience",
            SERVICE_BREG_AUDIENCE,
            SYNTHETIC_PARTY_ONE,
        ),
    ] {
        let body = acting_for_json(register, party);
        let response = env.send(Some(&env.cookie), &origin, Some(&body)).await;
        assert_acting_for_mutation_ok(&response, label);
        env.assert_me(&env.cookie, ActingFor::Chosen(register, party), label)
            .await;
    }
    assert_eq!(
        env.issuer_counts(),
        before_issuer,
        "register choices must not trigger issuer calls"
    );
    assert_eq!(
        env.harness.issuer.service_calls(),
        0,
        "register choices must not trigger service authority lookups"
    );

    let no_breg_origin = no_breg.origin();
    let no_breg_journal_before = no_breg_sink.text();
    let refused = no_breg
        .send(Some(&no_breg.cookie), &no_breg_origin, Some(&resolved))
        .await;
    assert_problem_kind(&refused, ProblemKind::ActingForInvalid, "no breg module");
    no_breg
        .assert_me(
            &no_breg.cookie,
            ActingFor::Null,
            "no breg module leaves /session/me unchanged",
        )
        .await;
    assert!(
        no_breg_sink.text() == no_breg_journal_before,
        "no breg module refusal must not write a journal entry"
    );
}

#[tokio::test]
async fn acting_for_set_is_journaled_before_it_is_stored() {
    for (seed_prior, party, expected_after) in [
        (false, SYNTHETIC_PARTY_ONE, ActingFor::Null),
        (true, SYNTHETIC_PARTY_TWO, CHOICE_ONE),
    ] {
        for (half, allow_writes) in [("request half", 0u64), ("response half", 1u64)] {
            let label = if seed_prior {
                format!("preserving prior, {half} fails")
            } else {
                format!("no prior choice, {half} fails")
            };
            let sink = AuditSink::default();
            let env = if seed_prior {
                ActingForEnv::seeded_with(Some(sink.clone())).await
            } else {
                ActingForEnv::start_with(true, "citizen-a", Some(sink.clone())).await
            };
            let origin = env.origin();
            let lines_before = sink.text().lines().count();
            sink.fail_after(allow_writes);

            let body = acting_for_json(PERSON_AUDIENCE, party);
            let refused = env.send(Some(&env.cookie), &origin, Some(&body)).await;
            assert_problem_kind(&refused, ProblemKind::Unavailable, &label);
            env.assert_me(&env.cookie, expected_after, &label).await;

            let added = parse_journal_lines(&sink.text(), lines_before, &label);
            let expected_added = usize::try_from(allow_writes).expect("fits");
            assert_eq!(added.len(), expected_added, "{label}: added journal lines");
            if let Some(entry) = added.first() {
                assert_eq!(entry["phase"], "request", "{label}: accepted half phase");
                assert_eq!(
                    entry["record"]["action"], "acting-for-set",
                    "{label}: accepted half action"
                );
            }
        }
    }
}

#[tokio::test]
async fn acting_for_clear_is_honoured_when_the_journal_fails() {
    let sink = AuditSink::default();
    let env = ActingForEnv::seeded_with(Some(sink.clone())).await;
    let origin = env.origin();
    let journal_before = sink.text();
    sink.fail_after(0);

    let cleared = env.send(Some(&env.cookie), &origin, None).await;
    assert_acting_for_mutation_ok(&cleared, "clear with failing journal");
    env.assert_me(&env.cookie, ActingFor::Null, "clear with failing journal")
        .await;
    assert!(
        sink.text() == journal_before,
        "clear with failing journal must not write an entry"
    );

    let call = env
        .harness
        .check("GET", "/api/registry/records", Some(&env.cookie))
        .await;
    assert_eq!(call.status, StatusCode::OK, "post-clear product call");
    assert!(
        audience_of(&bearer(&call)) == PERSON_AUDIENCE,
        "post-clear product call audience"
    );
    assert!(
        call.header(ACTING_FOR_HEADER).is_none(),
        "post-clear product call must carry no acting-for header"
    );
    assert!(
        call.header(ACTING_FOR_ACTOR_HEADER).is_none(),
        "post-clear product call must carry no acting-for-actor header"
    );
    if let Some(txn_token) = call.header(TXN_TOKEN_HEADER) {
        let verifier = env
            .harness
            .call_context_verifier
            .as_ref()
            .expect("call context verifier");
        let verified = verifier
            .verify_token_at(
                txn_token,
                PERSON_AUDIENCE,
                &bearer(&call),
                support::unix_now(),
            )
            .unwrap_or_else(|err| {
                panic!(
                    "post-clear txn-token verification failed ({})",
                    err.reason()
                )
            });
        assert!(
            verified.acting_for.is_none(),
            "post-clear txn-token must carry no party"
        );
    }
    assert!(
        sink.text() == journal_before,
        "post-clear product call must not write a journal entry"
    );
}

#[tokio::test]
async fn acting_for_noops_write_nothing() {
    let sink = AuditSink::default();
    let env = ActingForEnv::seeded_with(Some(sink.clone())).await;
    let empty_cookie = env.harness.sign_in("/apply/", "citizen-a").await.cookie;
    let origin = env.origin();
    let same_body = acting_for_json(PERSON_AUDIENCE, SYNTHETIC_PARTY_ONE);

    for (mode, fail_journal) in [("working journal", false), ("failing journal", true)] {
        if fail_journal {
            sink.fail_after(0);
        }
        let journal_before = sink.text();

        let cleared = env.send(Some(&empty_cookie), &origin, None).await;
        assert_acting_for_mutation_ok(&cleared, &format!("empty delete ({mode})"));
        env.assert_me(
            &empty_cookie,
            ActingFor::Null,
            &format!("empty delete ({mode})"),
        )
        .await;
        assert!(
            sink.text() == journal_before,
            "empty delete ({mode}) must not write a journal entry"
        );

        let repeated = env.send(Some(&env.cookie), &origin, Some(&same_body)).await;
        assert_acting_for_mutation_ok(&repeated, &format!("same-pair put ({mode})"));
        env.assert_me(&env.cookie, CHOICE_ONE, &format!("same-pair put ({mode})"))
            .await;
        assert!(
            sink.text() == journal_before,
            "same-pair put ({mode}) must not write a journal entry"
        );
    }
}

#[tokio::test]
async fn sign_out_with_a_party_writes_no_cleared_entry() {
    let sink = AuditSink::default();
    let env = ActingForEnv::seeded_with(Some(sink.clone())).await;
    let origin = env.origin();
    let lines_before = sink.text().lines().count();

    let out = env.harness.sign_out(Some(&env.cookie), &origin).await;
    assert_eq!(out.status, StatusCode::SEE_OTHER, "sign-out status");
    assert_eq!(
        env.harness
            .get("/session/me", Some(&env.cookie))
            .await
            .status,
        StatusCode::UNAUTHORIZED,
        "signed-out session must not be live"
    );

    let raw = sink.text();
    assert!(
        !raw.contains(SYNTHETIC_PARTY_ONE),
        "journal must not contain raw party UUID"
    );
    assert!(
        !raw.contains("\"acting-for-cleared\""),
        "sign-out with a party must write no acting-for-cleared entry"
    );
    let added = parse_journal_lines(&raw, lines_before, "sign-out with party");
    assert_eq!(added.len(), 2, "sign-out writes only request and response");
    for (phase, entry) in [("request", &added[0]), ("response", &added[1])] {
        let rec = &entry["record"];
        assert_eq!(entry["phase"], phase, "sign-out {phase} phase");
        assert_eq!(rec["action"], "sign-out", "sign-out {phase} action");
        for field in [
            "actingForRegister",
            "actingForReference",
            "previousActingForRegister",
            "previousActingForReference",
        ] {
            assert!(
                rec.get(field).is_none(),
                "sign-out {phase} must omit {field}"
            );
        }
    }
    assert_eq!(added[1]["record"]["outcome"], "ok", "sign-out outcome");
}

const BOUNDED_WAIT: Duration = Duration::from_secs(60);

struct TaskGuard<T>(Option<tokio::task::JoinHandle<T>>);

impl<T> TaskGuard<T> {
    fn new(handle: tokio::task::JoinHandle<T>) -> Self {
        Self(Some(handle))
    }

    async fn finish(mut self, timeout: Duration, label: &str) -> T {
        let result = tokio::time::timeout(timeout, self.0.as_mut().expect("task handle"))
            .await
            .unwrap_or_else(|_| panic!("{label}: background task timed out"))
            .unwrap_or_else(|_| panic!("{label}: background task failed"));
        self.0 = None;
        result
    }
}

impl<T> Drop for TaskGuard<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

fn sign_in_pseudonyms(
    raw: &str,
    hasher: &registry_platform_audit::AuditKeyHasher,
    issuer_origin: &str,
    subject: &str,
) -> (String, String) {
    let entries = parse_journal_lines(raw, 0, "sign-in lookup");
    let sign_ins: Vec<_> = entries
        .iter()
        .filter(|e| e["phase"] == "response" && e["record"]["action"] == "sign-in")
        .collect();
    assert_eq!(sign_ins.len(), 1, "expected one sign-in response");
    let expected_principal = journal_reference(hasher, PRINCIPAL_CLASS, [issuer_origin, subject]);
    let pseudonym = sign_ins[0]["record"]["principalPseudonym"]
        .as_str()
        .filter(|v| !v.is_empty())
        .expect("sign-in response missing principalPseudonym");
    assert!(
        pseudonym == expected_principal,
        "fixture audit profile principalPseudonym mismatch"
    );
    let client_pseudonym = sign_ins[0]["record"]["clientPseudonym"]
        .as_str()
        .filter(|v| !v.is_empty())
        .expect("sign-in response missing clientPseudonym");
    (pseudonym.to_owned(), client_pseudonym.to_owned())
}

#[tokio::test]
async fn acting_for_set_after_session_end_is_recorded_as_refused() {
    let hasher = fixture_audit_hasher();
    let pair_a = (PERSON_AUDIENCE, SYNTHETIC_PARTY_ONE);
    let pair_b = (SECOND_BREG_AUDIENCE, SYNTHETIC_PARTY_TWO);
    let ref_a = journal_reference(&hasher, ACTING_FOR_CLASS, [pair_a.0, pair_a.1]);
    let ref_b = journal_reference(&hasher, ACTING_FOR_CLASS, [pair_b.0, pair_b.1]);

    for (seed_prior, target, target_ref, prev_expected) in [
        (false, pair_a, ref_a.as_str(), None),
        (
            true,
            pair_b,
            ref_b.as_str(),
            Some((pair_a.0, ref_a.as_str())),
        ),
    ] {
        let label = if seed_prior {
            "switch after session end"
        } else {
            "initial set after session end"
        };
        let sink = AuditSink::default();
        let subject = "citizen-session-end-canary";
        let env = ActingForEnv::start_options(
            Options {
                functions: true,
                service_identity: true,
                audit_sink: Some(sink.clone()),
                edit: Box::new(with_register_test_modules),
                ..Options::default()
            },
            subject,
        )
        .await;
        let (pseudonym, client_pseudonym) =
            sign_in_pseudonyms(&sink.text(), &hasher, env.harness.issuer.origin(), subject);
        let origin = env.origin();

        if seed_prior {
            let seed_body = acting_for_json(pair_a.0, pair_a.1);
            let seeded = env.send(Some(&env.cookie), &origin, Some(&seed_body)).await;
            assert_acting_for_mutation_ok(&seeded, "seed prior choice before session end");
            env.assert_me(
                &env.cookie,
                CHOICE_ONE,
                "seeded prior choice before session end",
            )
            .await;
        }

        let lines_before = sink.text().lines().count();
        let signed_out = TaskGuard::new(
            env.harness
                .sign_out_during_next_audit_write(&sink, &env.cookie),
        );
        let target_body = acting_for_json(target.0, target.1);
        let response = tokio::time::timeout(
            BOUNDED_WAIT,
            env.send(Some(&env.cookie), &origin, Some(&target_body)),
        )
        .await
        .unwrap_or_else(|_| panic!("{label}: PUT timed out"));

        // Check the PUT answer before awaiting sign-out so a missing endpoint
        // fails at once and drops TaskGuard to abort the waiting task.
        assert_problem_kind(&response, ProblemKind::Expired, label);
        signed_out.finish(BOUNDED_WAIT, label).await;

        let me_after = env.harness.get("/session/me", Some(&env.cookie)).await;
        assert_problem_kind(&me_after, ProblemKind::Expired, &format!("{label}: me"));

        let raw = sink.text();
        let cookie_val = env.cookie.split_once('=').expect("session cookie pair").1;
        assert_journal_redacted(
            &raw,
            &[
                ("party one UUID", SYNTHETIC_PARTY_ONE),
                ("party two UUID", SYNTHETIC_PARTY_TWO),
                ("session cookie", cookie_val),
                ("synthetic subject", subject),
            ],
        );
        assert!(
            !raw.contains("\"acting-for-cleared\""),
            "{label}: session end must write no acting-for-cleared entry"
        );

        let added = parse_journal_lines(&raw, lines_before, label);
        let acting_for_set: Vec<_> = added
            .iter()
            .filter(|e| e["record"]["action"] == "acting-for-set")
            .collect();
        let sign_outs: Vec<_> = added
            .iter()
            .filter(|e| e["record"]["action"] == "sign-out")
            .collect();
        assert_eq!(
            acting_for_set.len(),
            4,
            "{label}: expected ok then refused request/response pairs"
        );
        assert_eq!(
            sign_outs.len(),
            2,
            "{label}: expected sign-out request/response pair"
        );
        assert_eq!(
            added.len(),
            6,
            "{label}: only acting-for-set and sign-out entries added"
        );

        let base = ExpectedJournalPair {
            action: "acting-for-set",
            outcome: "ok",
            reason: None,
            sign_in: "citizen",
            client_pseudonym: &client_pseudonym,
            principal_pseudonym: &pseudonym,
            party: Some((target.0, target_ref)),
            previous: prev_expected,
        };
        let mut correlations = std::collections::HashSet::new();
        assert_journal_pair(
            acting_for_set[0],
            acting_for_set[1],
            &base,
            &mut correlations,
            &format!("{label} ok pair"),
        );
        assert_journal_pair(
            acting_for_set[2],
            acting_for_set[3],
            &ExpectedJournalPair {
                outcome: "refused",
                reason: Some(ProblemKind::Expired.suffix()),
                ..base
            },
            &mut correlations,
            &format!("{label} refused pair"),
        );
        assert_journal_pair(
            sign_outs[0],
            sign_outs[1],
            &ExpectedJournalPair {
                action: "sign-out",
                party: None,
                previous: None,
                ..base
            },
            &mut correlations,
            &format!("{label} sign-out"),
        );
    }
}

#[tokio::test]
async fn acting_for_changes_in_one_session_are_ordered() {
    let sink = AuditSink::default();
    let subject = "citizen-ordered-choice-canary";
    let env = ActingForEnv::start_options(
        Options {
            functions: true,
            service_identity: true,
            audit_sink: Some(sink.clone()),
            edit: Box::new(with_register_test_modules),
            ..Options::default()
        },
        subject,
    )
    .await;
    let hasher = fixture_audit_hasher();
    let (pseudonym, client_pseudonym) =
        sign_in_pseudonyms(&sink.text(), &hasher, env.harness.issuer.origin(), subject);
    let origin = env.origin();
    let pair_a = (PERSON_AUDIENCE, SYNTHETIC_PARTY_ONE);
    let pair_b = (SECOND_BREG_AUDIENCE, SYNTHETIC_PARTY_TWO);
    let ref_a = journal_reference(&hasher, ACTING_FOR_CLASS, [pair_a.0, pair_a.1]);
    let ref_b = journal_reference(&hasher, ACTING_FOR_CLASS, [pair_b.0, pair_b.1]);
    let lines_before = sink.text().lines().count();

    let (first_writing_tx, first_writing_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
    sink.on_next_write(move || {
        let _ = first_writing_tx.send(());
        let _ = release_rx.recv_timeout(BOUNDED_WAIT);
    });

    let first_body = acting_for_json(pair_a.0, pair_a.1);
    let second_body = acting_for_json(pair_b.0, pair_b.1);
    let first_fut = env.send(Some(&env.cookie), &origin, Some(&first_body));
    tokio::pin!(first_fut);

    let first_early = tokio::select! {
        reply = &mut first_fut => Some(reply),
        ready = tokio::time::timeout(BOUNDED_WAIT, first_writing_rx) => {
            ready
                .expect("first PUT timed out before reaching journal write")
                .expect("first PUT journal hook dropped before firing");
            None
        }
    };
    if let Some(reply) = first_early {
        drop(release_tx);
        assert_acting_for_mutation_ok(&reply, "first PUT before journal write");
        panic!("first PUT completed without writing to the journal");
    }

    let second_fut = env.send(Some(&env.cookie), &origin, Some(&second_body));
    tokio::pin!(second_fut);

    // Drive second_fut onto loopback before releasing first_put, using
    // /session/me (which never takes the choice lock) as deterministic
    // server-round-trip probes with no timing sleeps.
    for round in 1..=2 {
        let probe_label = format!("me during held PUT round {round}");
        let second_early = tokio::time::timeout(BOUNDED_WAIT, async {
            tokio::select! {
                biased;
                reply = &mut second_fut => Some(reply),
                () = env.assert_me(&env.cookie, ActingFor::Null, &probe_label) => None,
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out probing /session/me during held PUT round {round}"));
        assert!(
            second_early.is_none(),
            "second PUT must wait behind first PUT held in journal write"
        );
    }

    release_tx
        .send(())
        .expect("release first PUT journal write");
    let (first_reply, second_reply) = tokio::time::timeout(BOUNDED_WAIT, async {
        tokio::join!(&mut first_fut, &mut second_fut)
    })
    .await
    .expect("ordered PUTs timed out after releasing journal write");
    assert_acting_for_mutation_ok(&first_reply, "first ordered PUT");
    assert_acting_for_mutation_ok(&second_reply, "second ordered PUT");

    env.assert_me(
        &env.cookie,
        ActingFor::Chosen(pair_b.0, pair_b.1),
        "final ordered choice",
    )
    .await;

    let raw = sink.text();
    let cookie_val = env.cookie.split_once('=').expect("session cookie pair").1;
    assert_journal_redacted(
        &raw,
        &[
            ("party one UUID", SYNTHETIC_PARTY_ONE),
            ("party two UUID", SYNTHETIC_PARTY_TWO),
            ("session cookie", cookie_val),
            ("synthetic subject", subject),
        ],
    );
    assert!(
        !raw.contains("\"acting-for-cleared\""),
        "ordered PUTs must not write acting-for-cleared"
    );

    let added = parse_journal_lines(&raw, lines_before, "ordered PUTs");
    assert_eq!(
        added.len(),
        4,
        "two ordered acting-for-set request/response pairs"
    );
    let base = ExpectedJournalPair {
        action: "acting-for-set",
        outcome: "ok",
        reason: None,
        sign_in: "citizen",
        client_pseudonym: &client_pseudonym,
        principal_pseudonym: &pseudonym,
        party: Some((pair_a.0, &ref_a)),
        previous: None,
    };
    let mut correlations = std::collections::HashSet::new();
    assert_journal_pair(
        &added[0],
        &added[1],
        &base,
        &mut correlations,
        "first ordered PUT",
    );
    assert_journal_pair(
        &added[2],
        &added[3],
        &ExpectedJournalPair {
            party: Some((pair_b.0, &ref_b)),
            previous: Some((pair_a.0, &ref_a)),
            ..base
        },
        &mut correlations,
        "second ordered PUT",
    );
}

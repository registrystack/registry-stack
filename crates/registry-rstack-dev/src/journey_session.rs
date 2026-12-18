// SPDX-License-Identifier: Apache-2.0

//! Real Registry Session sign-ins used by pre-browser Casework journeys.

use std::collections::BTreeMap;

use anyhow::{ensure, Context, Result};
use reqwest::{header, Method, Response, StatusCode};
use url::Url;
use zeroize::Zeroizing;

const MAXIMUM_AUDIENCE_HOPS: usize = 4;

pub(super) struct Config {
    pub public_origin: String,
    pub gateway_upstream: Option<String>,
    pub check_origin: String,
    pub issuer_origin: String,
    pub external: bool,
    pub sign_in_return: String,
    pub casework_prefix: String,
    pub casework_rewrite: Option<String>,
    pub run_id: String,
}

impl Config {
    fn gateway_url(&self, browser_url: &str) -> String {
        match &self.gateway_upstream {
            Some(upstream) => format!("{upstream}{}", &browser_url[self.public_origin.len()..]),
            None => browser_url.to_owned(),
        }
    }

    fn gateway_host(&self) -> Option<String> {
        self.gateway_upstream.as_ref()?;
        let url = Url::parse(&self.public_origin).ok()?;
        let host = url.host_str()?;
        Some(match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        })
    }

    fn https(&self) -> bool {
        self.public_origin.starts_with("https://")
    }

    fn issuer_location(&self, response: &Response, path: &str) -> Result<String> {
        if self.gateway_upstream.is_some() {
            let path = format!("{}{path}", super::session_run::ISSUER_PREFIX);
            let public = location(response, &self.public_origin, &path)?;
            Ok(self.gateway_url(&public))
        } else {
            location(response, &self.issuer_origin, path)
        }
    }
}

struct SignedIn {
    session_cookie: Zeroizing<String>,
    issuer_cookie: Option<Zeroizing<String>>,
}

pub(super) struct JourneySessions {
    config: Option<Config>,
    http: reqwest::Client,
    signed_in: BTreeMap<String, SignedIn>,
}

fn location(response: &Response, origin: &str, path: &str) -> Result<String> {
    let value = response
        .headers()
        .get(header::LOCATION)
        .context("Session answer has no redirect location")?
        .to_str()
        .context("Session redirect location is not text")?;
    let parsed = Url::parse(value).context("Session redirect location is not an absolute URL")?;
    ensure!(
        parsed.origin().ascii_serialization() == origin
            && parsed.path() == path
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.fragment().is_none(),
        "Session redirect left its fixed local authority"
    );
    Ok(parsed.into())
}

fn cookie(response: &Response, name: &str) -> Option<Zeroizing<String>> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok()?.split(';').next())
        .find(|pair| {
            pair.split_once('=')
                .is_some_and(|(key, value)| key == name && !value.is_empty())
        })
        .map(|pair| Zeroizing::new(pair.to_owned()))
}

fn transaction(page: &str) -> Result<&str> {
    let value = page
        .split("name=\"transaction\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .filter(|value| !value.is_empty() && value.len() <= 512)
        .context("the run issuer did not return a bounded identity transaction")?;
    ensure!(
        value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
        "the run issuer returned an invalid identity transaction"
    );
    Ok(value)
}

impl JourneySessions {
    pub(super) fn new(config: Option<Config>, http: reqwest::Client) -> Self {
        Self {
            config,
            http,
            signed_in: BTreeMap::new(),
        }
    }

    pub(super) fn enabled(&self) -> bool {
        self.config.is_some()
    }

    async fn sign_in(&self, actor: &str) -> Result<SignedIn> {
        let config = self.config.as_ref().context("missing journey Session")?;
        let https = config.https();
        let host_prefix = if https { "__Host-" } else { "" };
        let state_name = format!("{host_prefix}registry-signin-{}", config.run_id);
        let session_name = format!("{host_prefix}registry-session-{}", config.run_id);
        let issuer_name = if https {
            format!("__Secure-rstack_dev_session_{}", config.run_id)
        } else {
            format!("rstack_dev_session_{}", config.run_id)
        };
        let gateway_host = config.gateway_host();
        let mut sign_in = Url::parse(&format!("{}/session/sign-in", config.public_origin))?;
        sign_in
            .query_pairs_mut()
            .append_pair("return", &config.sign_in_return);
        let mut request = self.http.get(config.gateway_url(sign_in.as_str()));
        if let Some(host) = &gateway_host {
            request = request.header(header::HOST, host);
        }
        let start = request.send().await?;
        ensure!(
            start.status() == StatusCode::FOUND,
            "Registry Session refused journey sign-in"
        );
        let mut state = cookie(&start, &state_name)
            .context("Registry Session did not set its sign-in cookie")?;
        let mut authorization = config.issuer_location(&start, "/authorize")?;
        let mut issuer_cookie: Option<Zeroizing<String>> = None;

        for _ in 0..MAXIMUM_AUDIENCE_HOPS {
            let mut request = self.http.get(&authorization);
            if let Some(host) = &gateway_host {
                request = request.header(header::HOST, host);
            }
            if let Some(cookie) = &issuer_cookie {
                request = request.header(header::COOKIE, &**cookie);
            }
            let authorize = request.send().await?;
            let selected = if authorize.status() == StatusCode::OK {
                let page = authorize.text().await?;
                let transaction = transaction(&page)?;
                let mut target = Url::parse(&authorization)?;
                target.set_query(None);
                let mut request = self.http.post(target);
                if let Some(host) = &gateway_host {
                    request = request.header(header::HOST, host);
                }
                if config.gateway_upstream.is_some() {
                    request = request.header(header::ORIGIN, &config.public_origin);
                }
                request
                    .form(&[("transaction", transaction), ("identity", actor)])
                    .send()
                    .await?
            } else {
                ensure!(
                    authorize.status() == StatusCode::SEE_OTHER,
                    "the run issuer refused the journey identity"
                );
                authorize
            };
            ensure!(
                selected.status() == StatusCode::SEE_OTHER,
                "the run issuer refused the declared journey person"
            );
            if !config.external {
                if let Some(cookie) = cookie(&selected, &issuer_name) {
                    issuer_cookie = Some(cookie);
                }
            }
            let callback = location(&selected, &config.public_origin, "/session/callback")?;
            let mut request = self
                .http
                .get(config.gateway_url(&callback))
                .header(header::COOKIE, &*state);
            if let Some(host) = &gateway_host {
                request = request.header(header::HOST, host);
            }
            let answer = request.send().await?;
            if let Some(cookie) = cookie(&answer, &state_name) {
                state = cookie;
            }
            if answer.status() == StatusCode::OK {
                if !config.external {
                    ensure!(
                        issuer_cookie.is_some(),
                        "the run issuer did not set its session cookie"
                    );
                }
                return Ok(SignedIn {
                    session_cookie: cookie(&answer, &session_name)
                        .context("Registry Session did not set its journey cookie")?,
                    issuer_cookie,
                });
            }
            ensure!(
                answer.status() == StatusCode::FOUND,
                "Registry Session did not complete journey sign-in"
            );
            authorization = config.issuer_location(&answer, "/authorize")?;
        }
        anyhow::bail!("Registry Session exceeded its bounded audience sign-in sequence")
    }

    pub(super) async fn authorization(
        &mut self,
        actor: &str,
        method: &Method,
        target: &str,
    ) -> Result<header::HeaderValue> {
        let config = self.config.as_ref().context("missing journey Session")?;
        let target = if let Some(rewrite) = &config.casework_rewrite {
            let suffix = target
                .strip_prefix(rewrite)
                .context("the journey route is outside the authored Casework upstream prefix")?;
            format!("{}{suffix}", config.casework_prefix)
        } else {
            ensure!(
                target.starts_with(&config.casework_prefix),
                "the journey route is outside the authored Casework module prefix"
            );
            target.to_owned()
        };
        if !self.signed_in.contains_key(actor) {
            let signed_in = self.sign_in(actor).await?;
            self.signed_in.insert(actor.to_owned(), signed_in);
        }
        let signed_in = &self.signed_in[actor];
        let answer = self
            .http
            .request(
                method.clone(),
                format!("{}/check{target}", config.check_origin),
            )
            .header(header::COOKIE, &*signed_in.session_cookie)
            .header("registry-client", "page")
            .header(header::ORIGIN, &config.public_origin)
            .header("sec-fetch-site", "same-origin")
            .send()
            .await?;
        ensure!(
            answer.status() == StatusCode::OK,
            "Registry Session refused the journey's Casework route"
        );
        let mut values = answer.headers().get_all(header::AUTHORIZATION).iter();
        let authorization = values
            .next()
            .cloned()
            .context("Registry Session returned no Casework authorization")?;
        ensure!(
            values.next().is_none(),
            "Registry Session returned duplicate Casework authorization"
        );
        Ok(authorization)
    }

    pub(super) async fn sign_out_all(&mut self) -> Result<()> {
        let Some(config) = &self.config else {
            return Ok(());
        };
        let signed_in = std::mem::take(&mut self.signed_in);
        let mut first_error = None;
        for (_, session) in signed_in {
            if let Err(error) = self.sign_out(config, session).await {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    async fn sign_out(&self, config: &Config, session: SignedIn) -> Result<()> {
        let mut request = self
            .http
            .post(config.gateway_url(&format!("{}/session/sign-out", config.public_origin)))
            .header(header::COOKIE, &*session.session_cookie)
            .header(header::ORIGIN, &config.public_origin)
            .header("sec-fetch-site", "same-origin");
        if let Some(host) = config.gateway_host() {
            request = request.header(header::HOST, host);
        }
        let answer = request.send().await?;
        ensure!(
            answer.status() == StatusCode::SEE_OTHER,
            "Registry Session did not sign out a journey person"
        );
        if config.external {
            ensure!(
                answer
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|value| value.to_str().ok())
                    == Some("/session/signed-out"),
                "external journey sign-out did not return to Registry Session"
            );
            return Ok(());
        }
        let logout = config.issuer_location(&answer, "/logout")?;
        let issuer_cookie = session
            .issuer_cookie
            .context("missing the run issuer's journey cookie")?;
        let mut request = self
            .http
            .get(logout)
            .header(header::COOKIE, &*issuer_cookie);
        if let Some(host) = config.gateway_host() {
            request = request.header(header::HOST, host);
            request = request.header("sec-fetch-site", "same-origin");
        }
        let issuer = request.send().await?;
        ensure!(
            issuer.status() == StatusCode::SEE_OTHER,
            "the run issuer did not sign out a journey person"
        );
        let _ = location(&issuer, &config.public_origin, "/session/signed-out")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{to_bytes, Body},
        extract::{Request, State},
        response::Response as AxumResponse,
        Router,
    };
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct FakeSession {
        public: String,
        issuer: String,
        seen: Arc<Mutex<Vec<String>>>,
        external: bool,
    }

    fn answer(status: u16, headers: &[(&str, String)], body: &'static str) -> AxumResponse {
        let mut response = AxumResponse::builder().status(status);
        for (name, value) in headers {
            response = response.header(*name, value);
        }
        response.body(Body::from(body)).unwrap()
    }

    async fn fake_public(State(state): State<FakeSession>, request: Request) -> AxumResponse {
        let method = request.method().clone();
        let target = request
            .uri()
            .path_and_query()
            .map_or("/", |target| target.as_str())
            .to_owned();
        let cookie = request
            .headers()
            .get(header::COOKIE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_owned();
        state
            .seen
            .lock()
            .unwrap()
            .push(format!("public {method} {target}"));
        match (method, target.as_str()) {
            (
                Method::GET,
                "/session/sign-in?return=%2F" | "/session/sign-in?return=%2Fapply%2F",
            ) => answer(
                302,
                &[
                    (
                        header::LOCATION.as_str(),
                        format!("{}/authorize", state.issuer),
                    ),
                    (
                        header::SET_COOKIE.as_str(),
                        "registry-signin-0123456789abcdef0123456789abcdef=state; Path=/".to_owned(),
                    ),
                ],
                "",
            ),
            (Method::GET, "/session/callback") => {
                assert_eq!(
                    cookie,
                    "registry-signin-0123456789abcdef0123456789abcdef=state"
                );
                answer(
                    200,
                    &[(
                        header::SET_COOKIE.as_str(),
                        "registry-session-0123456789abcdef0123456789abcdef=session; Path=/"
                            .to_owned(),
                    )],
                    "",
                )
            }
            (
                Method::GET,
                "/check/registry/casework/v1/review-tasks?queue=open"
                | "/check/facility-review/review-tasks?queue=open",
            ) => {
                assert_eq!(
                    cookie,
                    "registry-session-0123456789abcdef0123456789abcdef=session"
                );
                assert_eq!(request.headers().get("registry-client").unwrap(), "page");
                assert_eq!(
                    request.headers().get(header::ORIGIN).unwrap(),
                    state.public.as_str()
                );
                answer(
                    200,
                    &[(header::AUTHORIZATION.as_str(), "Bearer checked".to_owned())],
                    "",
                )
            }
            (Method::POST, "/session/sign-out") => {
                assert_eq!(
                    cookie,
                    "registry-session-0123456789abcdef0123456789abcdef=session"
                );
                answer(
                    303,
                    &[(
                        header::LOCATION.as_str(),
                        if state.external {
                            "/session/signed-out".to_owned()
                        } else {
                            format!("{}/logout", state.issuer)
                        },
                    )],
                    "",
                )
            }
            _ => answer(404, &[], ""),
        }
    }

    async fn fake_issuer(State(state): State<FakeSession>, request: Request) -> AxumResponse {
        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        let cookie = request
            .headers()
            .get(header::COOKIE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let body = to_bytes(request.into_body(), 4096).await.unwrap();
        state
            .seen
            .lock()
            .unwrap()
            .push(format!("issuer {method} {path}"));
        match (method, path.as_str()) {
            (Method::GET, "/authorize") => answer(
                200,
                &[],
                "<input name=\"transaction\" value=\"transaction_1\">",
            ),
            (Method::POST, "/authorize") => {
                let fields: BTreeMap<_, _> =
                    url::form_urlencoded::parse(&body).into_owned().collect();
                assert_eq!(
                    fields.get("transaction").map(String::as_str),
                    Some("transaction_1")
                );
                assert_eq!(fields.get("identity").map(String::as_str), Some("officer"));
                let mut headers = vec![(
                    header::LOCATION.as_str(),
                    format!("{}/session/callback", state.public),
                )];
                if !state.external {
                    headers.push((
                        header::SET_COOKIE.as_str(),
                        "rstack_dev_session_0123456789abcdef0123456789abcdef=issuer; Path=/"
                            .to_owned(),
                    ));
                }
                answer(303, &headers, "")
            }
            (Method::GET, "/logout") => {
                assert_eq!(
                    cookie,
                    "rstack_dev_session_0123456789abcdef0123456789abcdef=issuer"
                );
                answer(
                    303,
                    &[(
                        header::LOCATION.as_str(),
                        format!("{}/session/signed-out", state.public),
                    )],
                    "",
                )
            }
            _ => answer(404, &[], ""),
        }
    }

    #[test]
    fn the_synthetic_picker_transaction_is_bounded_and_opaque() {
        assert_eq!(
            transaction("<input name=\"transaction\" value=\"abc_123-XYZ\">").unwrap(),
            "abc_123-XYZ"
        );
        for refused in [
            "<input name=\"transaction\" value=\"\">",
            "<input name=\"transaction\" value=\"contains space\">",
            "<input name=\"transaction\" value=\"../other\">",
            "<input name=\"identity\" value=\"actor\">",
        ] {
            assert!(transaction(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn redirect_location_carries_the_canonical_origin_and_path() {
        let response = Response::from(
            axum::http::Response::builder()
                .status(302)
                .header(
                    header::LOCATION,
                    "https://PREVIEW.example.test:443/session/callback?code=fixture",
                )
                .body(reqwest::Body::default())
                .unwrap(),
        );
        assert_eq!(
            location(
                &response,
                "https://preview.example.test",
                "/session/callback"
            )
            .unwrap(),
            "https://preview.example.test/session/callback?code=fixture"
        );
    }

    #[test]
    fn journey_session_cookie_names_are_run_scoped() {
        let response = Response::from(
            axum::http::Response::builder()
                .status(200)
                .header(header::SET_COOKIE, "registry-session-other=wrong; Path=/")
                .header(
                    header::SET_COOKIE,
                    "registry-session-run123=right; Path=/; HttpOnly",
                )
                .body(reqwest::Body::default())
                .unwrap(),
        );
        assert_eq!(
            &**cookie(&response, "registry-session-run123").unwrap(),
            "registry-session-run123=right"
        );
        assert!(cookie(&response, "registry-session-run").is_none());
    }

    #[tokio::test]
    async fn a_startup_person_uses_session_check_and_signs_out() {
        startup_person_uses_session(false).await;
    }

    #[tokio::test]
    async fn a_startup_person_uses_the_external_provider_and_session_sign_out() {
        startup_person_uses_session(true).await;
    }

    async fn startup_person_uses_session(external: bool) {
        let public_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let state = FakeSession {
            public: format!("http://{}", public_listener.local_addr().unwrap()),
            issuer: format!("http://{}", issuer_listener.local_addr().unwrap()),
            seen: seen.clone(),
            external,
        };
        let public_state = state.clone();
        let public = tokio::spawn(async move {
            axum::serve(
                public_listener,
                Router::new().fallback(fake_public).with_state(public_state),
            )
            .await
            .unwrap()
        });
        let issuer_state = state.clone();
        let issuer = tokio::spawn(async move {
            axum::serve(
                issuer_listener,
                Router::new().fallback(fake_issuer).with_state(issuer_state),
            )
            .await
            .unwrap()
        });
        let http = registry_platform_httputil::reqwest_client_builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let mut sessions = JourneySessions::new(
            Some(Config {
                public_origin: state.public.clone(),
                check_origin: state.public.clone(),
                gateway_upstream: None,
                issuer_origin: state.issuer.clone(),
                external,
                sign_in_return: if external { "/apply/" } else { "/" }.to_owned(),
                casework_prefix: if external {
                    "/facility-review/"
                } else {
                    "/registry/casework/"
                }
                .to_owned(),
                casework_rewrite: Some(if external { "/v1/" } else { "/" }.to_owned()),
                run_id: "0123456789abcdef0123456789abcdef".to_owned(),
            }),
            http,
        );

        let authorization = sessions
            .authorization("officer", &Method::GET, "/v1/review-tasks?queue=open")
            .await
            .unwrap();
        assert_eq!(authorization, "Bearer checked");
        sessions.sign_out_all().await.unwrap();
        let mut expected = vec![
            if external {
                "public GET /session/sign-in?return=%2Fapply%2F"
            } else {
                "public GET /session/sign-in?return=%2F"
            },
            "issuer GET /authorize",
            "issuer POST /authorize",
            "public GET /session/callback",
            if external {
                "public GET /check/facility-review/review-tasks?queue=open"
            } else {
                "public GET /check/registry/casework/v1/review-tasks?queue=open"
            },
            "public POST /session/sign-out",
        ];
        if !external {
            expected.push("issuer GET /logout");
        }
        assert_eq!(*seen.lock().unwrap(), expected);
        public.abort();
        issuer.abort();
    }

    #[tokio::test]
    async fn sign_out_attempts_every_started_person_after_one_refusal() {
        #[derive(Clone)]
        struct SignOutState(Arc<Mutex<Vec<String>>>);

        async fn sign_out(State(state): State<SignOutState>, request: Request) -> AxumResponse {
            let cookie = request
                .headers()
                .get(header::COOKIE)
                .and_then(|value| value.to_str().ok())
                .unwrap_or("")
                .to_owned();
            state.0.lock().unwrap().push(cookie.clone());
            if cookie.ends_with("=refused") {
                answer(500, &[], "")
            } else {
                answer(
                    303,
                    &[(header::LOCATION.as_str(), "/session/signed-out".to_owned())],
                    "",
                )
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let server_seen = seen.clone();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new()
                    .fallback(sign_out)
                    .with_state(SignOutState(server_seen)),
            )
            .await
            .unwrap()
        });
        let http = registry_platform_httputil::reqwest_client_builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let mut sessions = JourneySessions::new(
            Some(Config {
                public_origin: origin.clone(),
                check_origin: origin.clone(),
                gateway_upstream: None,
                issuer_origin: origin,
                external: true,
                sign_in_return: "/".to_owned(),
                casework_prefix: "/review/".to_owned(),
                casework_rewrite: Some("/v1/".to_owned()),
                run_id: "0123456789abcdef0123456789abcdef".to_owned(),
            }),
            http,
        );
        sessions.signed_in.insert(
            "first".to_owned(),
            SignedIn {
                session_cookie: Zeroizing::new("session=refused".to_owned()),
                issuer_cookie: None,
            },
        );
        sessions.signed_in.insert(
            "second".to_owned(),
            SignedIn {
                session_cookie: Zeroizing::new("session=signed-out".to_owned()),
                issuer_cookie: None,
            },
        );

        let error = sessions
            .sign_out_all()
            .await
            .expect_err("the first refusal remains visible")
            .to_string();
        assert!(error.contains("did not sign out"), "{error}");
        assert_eq!(
            *seen.lock().unwrap(),
            ["session=refused", "session=signed-out"]
        );
        server.abort();
    }
}

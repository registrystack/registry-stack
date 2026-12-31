// SPDX-License-Identifier: Apache-2.0
//! An Evidence issuer whose clock differs from the one of this host. The
//! issuer signs real assertions on loopback, so both the verifier's policy
//! and Flow's own bounds decide.
use super::*;
use crate::clock::tests::{logged, NAMES_THE_CLOCK};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::SecondsFormat;
use registry_platform_crypto::{sign, PrivateJwk};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

/// The synthetic key that the verifier's own fixtures publish.
const ISSUER_KEY: &str = r#"{"kty":"EC","crv":"P-256","d":"MInq88dvxx-e1-MEfmdes4I6Gt2QbsKoEmYyk2j0Oj4","x":"3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4","y":"GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU","alg":"ES256","kid":"_QkPweRjMZxmIHnz7v8tj3coTKx-90L2LRsZbkeP_Bo"}"#;

/// Another synthetic key. No test signs with it, so only its public half is here.
pub(crate) const EARLIER_KEY: &str = r#"{"kty":"EC","crv":"P-256","x":"djy8BED22s3ewqN8iFCoPF580hM9KL_28uszY3hvTqk","y":"wY4ICHv1AdSym0v9nZAFvElBuTEr-8kFUSNg2vqUizM","alg":"ES256","kid":"7GggKVpyZj4Mecd239rkHpvqPxsO6fgq7KI-QF8gPmw"}"#;

/// Whole seconds from now. An assertion states its times in seconds.
#[derive(Clone, Copy)]
pub(crate) struct Times {
    issued: i64,
    observed: i64,
    valid: i64,
}

pub(crate) struct Issuer {
    pub(crate) facts: Value,
    pub(crate) key: PrivateJwk,
    pub(crate) listener: TcpListener,
}

impl Issuer {
    pub(crate) async fn start(keys: &std::path::Path) -> Self {
        let key = PrivateJwk::parse(ISSUER_KEY).unwrap();
        let jwks = json!({"keys":[key.public()]}).to_string();
        std::fs::write(keys.join("jwks"), &jwks).unwrap();
        let mut facts = fixture();
        facts["jwksDigest"] = json!(sha256_uri(jwks.as_bytes()));
        facts["subject"] = json!(format!("urn:evidence:subject:v1_{}", "A".repeat(43)));
        Self {
            facts,
            key,
            listener: TcpListener::bind("127.0.0.1:0").await.unwrap(),
        }
    }

    fn catalogue(&self) -> Value {
        let f = &self.facts;
        let text = |name| json!({"type":"string","name":name,"minimumBytes":1,"maximumBytes":200});
        json!({"schema":"registry.evidence-definitions/v1","assuranceProfile":"local",
            "audience":f["audience"],"issuedBy":f["issuer"],"providedBy":f["owner"],
            "maximumHolderBoundBatchSize":1,"definitions":[{"handle":"eligible",
                "requirement":f["question"],"configurationRevision":f["questionDigest"],
                "kind":"criterion","evidenceType":f["evidenceType"],"purpose":"fixture-eligibility",
                "responseFormats":["signed-jws"],"referenceFrameworks":["urn:example:framework"],
                "subjects":[{"role":"subject","cardinality":"one","selector":{
                    "profile":"person-demographics-v1","valueOrigin":"request","maximumAggregateBytes":420,
                    "fields":[text("given_name"),text("family_name"),{"type":"date","name":"birth_date"}]}}],
                "concepts":[{"handle":"eligible","concept":f["concept"],"required":true,"form":{"type":"boolean"}}]}]})
    }

    fn assertion(&self, nonce: &Value, times: Times) -> Value {
        let f = &self.facts;
        let now = Utc::now();
        let at = |seconds| {
            (now + TimeDelta::seconds(seconds)).to_rfc3339_opts(SecondsFormat::Secs, true)
        };
        let payload = json!({"schema":"registry.assertion-evidence/v1",
            "assuranceProfile":"local","subjectBinding":"audience-scoped","channel":"source",
            "requestNonce":nonce,"id":"urn:example:evidence:1","type":"Evidence",
            "supportsRequirement":f["question"],"isConformantTo":f["evidenceType"],
            "issuedBy":f["issuer"],"providedBy":f["owner"],"issuedAt":at(times.issued),
            "observedAt":at(times.observed),"validUntil":at(times.valid),
            "purpose":"fixture-eligibility","audience":f["audience"],
            "configurationRevision":f["questionDigest"],
            "subjects":[{"role":"subject","binding":f["subject"]}],
            "supportedValues":[{"providesValueFor":f["concept"],"value":true}]});
        let encode = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
        let protected = encode(json!({"alg":"ES256","kid":self.key.kid,
            "typ":"evidence+jws","cty":"application/evidence+json"}));
        let payload = encode(payload);
        let signature = sign(format!("{protected}.{payload}").as_bytes(), &self.key).unwrap();
        json!({"protected":protected,"payload":payload,"signature":URL_SAFE_NO_PAD.encode(signature)})
    }

    pub(crate) async fn serve(&self, times: Times) {
        loop {
            let (mut socket, _) = self.listener.accept().await.unwrap();
            let (head, body) = receive(&mut socket).await;
            let (kind, reply) = if head.starts_with("GET /v1/evidence-definitions ") {
                ("application/json", self.catalogue())
            } else if head.starts_with("POST /v1/evidence-operations ") {
                let command: Value = serde_json::from_slice(&body).unwrap();
                ("application/json", receipt(&command, times))
            } else {
                assert!(head.starts_with("POST /v1/evidence "), "{head}");
                let request: Value = serde_json::from_slice(&body).unwrap();
                (
                    "application/jose+json",
                    self.assertion(&request["requestNonce"], times),
                )
            };
            let reply = reply.to_string();
            let head = format!("HTTP/1.1 200 OK\r\ntraceparent: 00-0123456789abcdef0123456789abcdef-0123456789abcdef-01\r\nContent-Type: {kind}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", reply.len());
            socket.write_all((head + &reply).as_bytes()).await.unwrap();
        }
    }
}

/// A private status receipt. Its handle has the form of the request nonce.
fn receipt(command: &Value, times: Times) -> Value {
    let now = Utc::now().timestamp();
    let generation = &command["expectedGeneration"];
    json!({"nonce":command["nonce"],"generation":generation,"receipt":{
        "generation":generation,"handle":command["nonce"],"outcome":"current",
        "verifiedAt":now + times.observed,"usableUntil":now + times.valid}})
}

async fn receive(socket: &mut TcpStream) -> (String, Vec<u8>) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 32768);
        head.push(socket.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap();
    let size = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map_or(0, |(_, value)| value.trim().parse().unwrap());
    let mut body = vec![0; size];
    socket.read_exact(&mut body).await.unwrap();
    (head, body)
}

fn installed(config: &Config, p: &Plan, keys: &std::path::Path, issuer: &Issuer) -> Arc<dyn Owner> {
    try_install(config, p, keys, issuer).unwrap()
}

fn try_install(
    config: &Config,
    p: &Plan,
    keys: &std::path::Path,
    issuer: &Issuer,
) -> Result<Arc<dyn Owner>> {
    let process = &p.processes["service"];
    let step = &process.steps["check"];
    let binding = binding();
    let endpoint = format!("http://{}", issuer.listener.local_addr().unwrap());
    install(
        config,
        Context {
            plan: p,
            process,
            step,
            operation: p.operation(step).unwrap(),
            binding: &binding,
            profile: "granted".into(),
            endpoint: endpoint.parse().unwrap(),
            token: Arc::new(StaticToken::new("synthetic").unwrap()),
            peer: PeerPolicy::AcceptDevelopmentPeer,
            database: None,
            proposed: true,
            resolver: Arc::new(SecretResolver::new([SecretProvider::File], keys).unwrap()),
            connections: &BTreeMap::new(),
        },
        false,
    )
}

/// One attempt against the issuer and everything that it logs.
fn observe(site: impl FnOnce(&mut Issuer) -> Value, times: Times) -> (Observation, String) {
    observe_as(site, |site| serde_json::from_value(site).unwrap(), times)
}

fn observe_as(
    site: impl FnOnce(&mut Issuer) -> Value,
    config: impl FnOnce(Value) -> Config,
    times: Times,
) -> (Observation, String) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    logged(|| {
        runtime.block_on(async {
            let directory = tempfile::tempdir().unwrap();
            let keys = directory.path().canonicalize().unwrap();
            let mut issuer = Issuer::start(&keys).await;
            let site = site(&mut issuer);
            let p = plan(&site);
            let owner = installed(&config(site), &p, &keys, &issuer);
            let (mut request, _) = make_request(&p, &issuer.facts);
            request.protected["prepared"] = owner.prepare(&request).await.unwrap().unwrap();
            tokio::select! {
                () = issuer.serve(times) => unreachable!("the issuer serves until the answer is read"),
                observed = owner.observe(&request, Mode::Dispatch, None) => observed,
            }
        })
    })
}

/// A signed answer to the approved question.
fn answer(times: Times) -> (Observation, String) {
    observe(|issuer| config(&issuer.facts), times)
}

/// The answer of an issuer whose key the active installation has revoked.
#[test]
fn an_answer_signed_with_a_key_revoked_since_is_refused_and_the_log_says_why() {
    let kid = PrivateJwk::parse(ISSUER_KEY).unwrap().kid.clone().unwrap();
    let config = |revoked: &[String]| {
        let revoked = revoked.iter().cloned().collect();
        move |site: Value| {
            let mut config: Config = serde_json::from_value(site).unwrap();
            let pinned = pin(&config).unwrap();
            config.revoke(&revoked);
            // The request of the earlier run keeps its approved profile.
            assert_eq!(pin(&config).unwrap(), pinned);
            config
        }
    };
    let other = "A".repeat(43);
    let site = |issuer: &mut Issuer| super::config(&issuer.facts);
    let (accepted, log) = observe_as(site, config(std::slice::from_ref(&other)), ahead(0));
    assert!(matches!(accepted, Observation::Confirmed { .. }), "{log}");
    let (refused, log) = observe_as(site, config(&[other, kid.clone()]), ahead(0));
    assert!(matches!(refused, Observation::UntrustedKey), "{log}");
    assert!(
        log.contains("signing key") && log.contains("verifier.check"),
        "{log}"
    );
    assert!(!log.contains(&kid), "{log}");
}

/// The issuer changes its signing key while an earlier run is open. Its own
/// set holds the key before the change, the active installation pins `active`.
fn after_the_change(
    active: impl FnOnce(&Value, &PrivateJwk) -> Value,
    edit: impl FnOnce(&mut Config, &mut Config, &PrivateJwk),
) -> Result<Observation> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let directory = tempfile::tempdir().unwrap();
        let keys = directory.path().canonicalize().unwrap();
        let issuer = Issuer::start(&keys).await;
        let before = serde_json::from_str::<Value>(EARLIER_KEY).unwrap();
        let pinned = |name: &str, set: Value| -> Config {
            let set = set.to_string();
            std::fs::write(keys.join(name), &set).unwrap();
            let mut site = config(&issuer.facts);
            site["jwksRef"] = json!(format!("secret:file/{name}"));
            site["jwksDigest"] = json!(sha256_uri(set.as_bytes()));
            serde_json::from_value(site).unwrap()
        };
        let mut earlier = pinned("earlier", json!({"keys":[before]}));
        let mut current = pinned("active", active(&before, &issuer.key));
        let approved = pin(&earlier).unwrap();
        edit(&mut earlier, &mut current, &issuer.key);
        // The request of the earlier run keeps its approved profile.
        assert_eq!(pin(&earlier).unwrap(), approved);
        let p = plan(&config(&issuer.facts));
        let owner = try_install(&earlier, &p, &keys, &issuer)?;
        let (mut request, _) = make_request(&p, &issuer.facts);
        request.protected["prepared"] = owner.prepare(&request).await.unwrap().unwrap();
        Ok(tokio::select! {
            () = issuer.serve(ahead(0)) => unreachable!("the issuer serves until the answer is read"),
            observed = owner.observe(&request, Mode::Dispatch, None) => observed,
        })
    })
}

fn both(before: &Value, after: &PrivateJwk) -> Value {
    json!({"keys":[before, after.public()]})
}

fn only_the_later(_before: &Value, after: &PrivateJwk) -> Value {
    json!({"keys":[after.public()]})
}

fn follow(earlier: &mut Config, active: &mut Config, _key: &PrivateJwk) {
    earlier.follow(active);
}

#[test]
fn an_earlier_run_trusts_the_later_key_that_the_active_installation_pins() {
    for active in [both as fn(&Value, &PrivateJwk) -> Value, only_the_later] {
        let accepted = after_the_change(active, follow).unwrap();
        assert!(matches!(accepted, Observation::Confirmed { .. }));
    }
}

#[test]
fn an_earlier_run_trusts_no_later_key_without_the_active_installation() {
    let alone = |_: &mut Config, _: &mut Config, _: &PrivateJwk| {};
    let foreign = |earlier: &mut Config, active: &mut Config, _: &PrivateJwk| {
        active.selection.issuer = ExternalId::new("urn:example:other-issuer").unwrap();
        earlier.follow(active);
    };
    let revoked = |earlier: &mut Config, active: &mut Config, key: &PrivateJwk| {
        earlier.follow(active);
        earlier.revoke(&BTreeSet::from([key.kid.clone().unwrap()]));
    };
    for refused in [
        after_the_change(both, alone),
        after_the_change(both, foreign),
        after_the_change(both, revoked),
    ] {
        assert!(matches!(refused, Ok(Observation::UntrustedKey)));
    }
}

#[test]
fn one_key_id_for_two_keys_refuses_the_activation() {
    let mixed = |before: &Value, after: &PrivateJwk| {
        let mut key = json!(after.public());
        key["kid"] = before["kid"].clone();
        json!({"keys":[key]})
    };
    let revoked = |earlier: &mut Config, active: &mut Config, _: &PrivateJwk| {
        earlier.follow(active);
        let before = serde_json::from_str::<Value>(EARLIER_KEY).unwrap();
        earlier.revoke(&BTreeSet::from([before["kid"].as_str().unwrap().into()]));
    };
    for refused in [
        after_the_change(mixed, follow),
        after_the_change(mixed, revoked),
    ] {
        assert_eq!(refused.err(), Some(Error::Incompatible));
    }
}

#[test]
fn a_revoked_key_under_another_id_refuses_the_activation() {
    let renamed = |_: &Value, after: &PrivateJwk| {
        let mut key = json!(after.public());
        key["kid"] = json!("A".repeat(43));
        json!({"keys":[key]})
    };
    let revoked = |earlier: &mut Config, active: &mut Config, key: &PrivateJwk| {
        earlier.follow(active);
        earlier.revoke(&BTreeSet::from([key.kid.clone().unwrap()]));
    };
    let refused = after_the_change(renamed, revoked).err();
    assert_eq!(refused, Some(Error::Incompatible));
}

/// Neither key set can be left out, so a missing file stops the activation.
#[test]
fn a_missing_key_set_is_refused() {
    let without_active = |earlier: &mut Config, active: &mut Config, _: &PrivateJwk| {
        active.jwks_ref = serde_json::from_value(json!("secret:file/absent")).unwrap();
        earlier.follow(active);
    };
    let refused = after_the_change(both, without_active).err();
    assert_eq!(refused, Some(Error::Unavailable));

    let empty = tempfile::tempdir().unwrap();
    let root = empty.path().canonicalize().unwrap();
    let resolver = SecretResolver::new([SecretProvider::File], root).unwrap();
    let own = serde_json::from_value(installation_fixture()).unwrap();
    assert_eq!(key_sets(&own, &resolver).err(), Some(Error::Unavailable));
}

#[test]
fn a_changed_active_key_set_is_refused() {
    let changed = |earlier: &mut Config, active: &mut Config, _: &PrivateJwk| {
        active.jwks_digest = earlier.jwks_digest.clone();
        earlier.follow(active);
    };
    let refused = after_the_change(both, changed).err();
    assert_eq!(refused, Some(Error::Incompatible));
}

/// The status of a credential, read through the private operations.
fn status(times: Times) -> (Observation, String) {
    let site = |issuer: &mut Issuer| {
        issuer.facts["filing"] = json!("synthetic-filing");
        issuer.facts["asset"] = json!("synthetic-credential");
        let mut site = private_config("status", "", "required");
        site["jwksDigest"] = issuer.facts["jwksDigest"].clone();
        site
    };
    observe(site, times)
}

fn instant(output: &Value, field: &str) -> DateTime<Utc> {
    serde_json::from_value(output[field].clone()).unwrap()
}

/// Whole seconds ahead of this host. All dates of the issuer move together.
pub(crate) fn ahead(seconds: i64) -> Times {
    Times {
        issued: seconds,
        observed: seconds,
        valid: seconds + 200,
    }
}

#[test]
fn an_answer_from_an_issuer_slightly_ahead_is_accepted_without_a_longer_age() {
    for seconds in [0, 2, 55] {
        for private in [false, true] {
            let before = Utc::now();
            let (observed, log) = if private {
                status(ahead(seconds))
            } else {
                answer(ahead(seconds))
            };
            let Observation::Confirmed {
                output, evidence, ..
            } = observed
            else {
                panic!("the answer of an issuer {seconds} seconds ahead was refused: {log}")
            };
            let after = Utc::now();
            let (state, dates) = if private {
                ("current", &evidence)
            } else {
                ("verified", &output)
            };
            assert_eq!(output["status"], state);
            // The installation allows sixty seconds. They start now at the latest.
            let until = instant(dates, "usableUntil");
            assert!(until <= after + TimeDelta::seconds(60), "{seconds}");
            assert!(until > before + TimeDelta::seconds(58), "{seconds}");
            assert!(instant(dates, "verifiedAt") <= after);
            assert!(!log.contains(NAMES_THE_CLOCK), "{log}");
        }
    }
}

#[test]
fn an_answer_from_an_issuer_too_far_ahead_is_unclear() {
    let issued = Times {
        observed: 0,
        ..ahead(70)
    };
    for (result, log) in [answer(ahead(70)), answer(issued), status(ahead(70))] {
        assert!(matches!(result, Observation::Unknown), "{log}");
        assert!(
            log.contains(NAMES_THE_CLOCK) && log.contains("verifier.check"),
            "{log}"
        );
    }
}

/// The installation approves a validity of three hundred seconds.
#[test]
fn an_answer_whose_dates_do_not_fit_is_refused_without_blaming_a_clock() {
    let long = Times {
        issued: 0,
        observed: 0,
        valid: 400,
    };
    let reversed = Times {
        issued: -10,
        observed: 0,
        valid: 100,
    };
    let old = Times {
        issued: -200,
        observed: -200,
        valid: -100,
    };
    for times in [long, reversed, old] {
        let (result, log) = answer(times);
        assert!(matches!(result, Observation::Invalid), "{log}");
        assert!(
            log.contains("dates") && log.contains("verifier.check"),
            "{log}"
        );
        assert!(!log.contains(NAMES_THE_CLOCK), "{log}");
    }
}

/// The verifier's clock difference also extends its expiry check. Only
/// Flow's own bound refuses these answers.
#[test]
fn an_expired_answer_is_refused_inside_the_clock_tolerance() {
    for valid in [0, -1, -55] {
        let times = Times {
            issued: -58,
            observed: -58,
            valid,
        };
        for (result, log) in [answer(times), status(times)] {
            assert!(matches!(result, Observation::Invalid), "{valid}: {log}");
        }
    }
}

#[test]
fn an_observation_slightly_ahead_counts_from_now() {
    let now = Utc::now();
    let seconds = TimeDelta::seconds;
    for ahead in [1, 59, 60] {
        assert_eq!(
            usable_until(
                "verifier.check",
                now,
                now + seconds(ahead),
                now + seconds(100),
                60,
                90
            ),
            Ok(now + seconds(60))
        );
    }
    assert_eq!(
        usable_until(
            "verifier.check",
            now,
            now + seconds(61),
            now + seconds(100),
            60,
            90
        ),
        Err(Error::Unavailable)
    );
}

#[test]
fn an_expiry_ends_at_the_exact_moment_whatever_the_observation_says() {
    let now = Utc::now();
    for observed in [now - TimeDelta::seconds(1), now + TimeDelta::seconds(30)] {
        let refused = usable_until("verifier.check", now, observed, now, 60, 90);
        assert_eq!(refused, Err(Error::Invalid));
        let last = now + TimeDelta::milliseconds(1);
        assert_eq!(
            usable_until("verifier.check", now, observed, last, 60, 90),
            Ok(last)
        );
    }
}

// SPDX-License-Identifier: Apache-2.0
//! An Evidence issuer whose clock differs from the one of this host. The
//! issuer signs real assertions on loopback, so both the verifier's policy
//! and Flow's own bounds decide.
use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::SecondsFormat;
use registry_platform_crypto::{sign, PrivateJwk};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

/// The synthetic key that the verifier's own fixtures publish.
const ISSUER_KEY: &str = r#"{"kty":"EC","crv":"P-256","d":"MInq88dvxx-e1-MEfmdes4I6Gt2QbsKoEmYyk2j0Oj4","x":"3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4","y":"GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU","alg":"ES256","kid":"_QkPweRjMZxmIHnz7v8tj3coTKx-90L2LRsZbkeP_Bo"}"#;

/// Whole seconds from now. An assertion states its times in seconds.
#[derive(Clone, Copy)]
struct Times {
    issued: i64,
    observed: i64,
    valid: i64,
}

struct Issuer {
    facts: Value,
    key: PrivateJwk,
    listener: TcpListener,
}

impl Issuer {
    async fn start(keys: &std::path::Path) -> Self {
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

    async fn serve(&self, times: Times) {
        loop {
            let (mut socket, _) = self.listener.accept().await.unwrap();
            let (head, body) = receive(&mut socket).await;
            let (kind, reply) = if head.starts_with("GET /v1/evidence-definitions ") {
                ("application/json", self.catalogue())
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

async fn answer(times: Times) -> Observation {
    let directory = tempfile::tempdir().unwrap();
    let keys = directory.path().canonicalize().unwrap();
    let issuer = Issuer::start(&keys).await;
    let site = config(&issuer.facts);
    let p = plan(&site);
    let process = &p.processes["service"];
    let step = &process.steps["check"];
    let binding = binding();
    let connections = BTreeMap::new();
    let endpoint = format!("http://{}", issuer.listener.local_addr().unwrap());
    let owner = install(
        &serde_json::from_value(site).unwrap(),
        Context {
            plan: &p,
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
            resolver: Arc::new(SecretResolver::new([SecretProvider::File], &keys).unwrap()),
            connections: &connections,
        },
        false,
    )
    .unwrap();
    let (mut request, _) = make_request(&p, &issuer.facts);
    request.protected["prepared"] = owner.prepare(&request).await.unwrap().unwrap();
    tokio::select! {
        () = issuer.serve(times) => unreachable!("the issuer serves until the answer is read"),
        observed = owner.observe(&request, Mode::Dispatch, None) => observed,
    }
}

fn instant(output: &Value, field: &str) -> DateTime<Utc> {
    serde_json::from_value(output[field].clone()).unwrap()
}

#[tokio::test]
async fn an_answer_from_an_issuer_slightly_ahead_is_accepted_without_a_longer_age() {
    for ahead in [0, 2, 55] {
        let before = Utc::now();
        let observed = answer(Times {
            issued: ahead,
            observed: ahead,
            valid: ahead + 200,
        })
        .await;
        let Observation::Confirmed { output, .. } = observed else {
            panic!("the answer of an issuer {ahead} seconds ahead was refused")
        };
        let after = Utc::now();
        assert_eq!(output["status"], "verified");
        // The installation allows sixty seconds. They start now at the latest.
        let until = instant(&output, "usableUntil");
        assert!(until <= after + TimeDelta::seconds(60), "{ahead}");
        assert!(until > before + TimeDelta::seconds(58), "{ahead}");
        assert!(instant(&output, "verifiedAt") <= after);
    }
}

#[tokio::test]
async fn an_answer_from_an_issuer_too_far_ahead_is_unclear() {
    for (issued, observed) in [(70, 70), (70, 0)] {
        let result = answer(Times {
            issued,
            observed,
            valid: 200,
        })
        .await;
        assert!(matches!(result, Observation::Unknown), "{issued}");
    }
}

/// The verifier's clock difference also extends its expiry check. Only
/// Flow's own bound refuses these answers.
#[tokio::test]
async fn an_expired_answer_is_refused_inside_the_clock_tolerance() {
    for valid in [0, -1, -55] {
        let result = answer(Times {
            issued: -58,
            observed: -58,
            valid,
        })
        .await;
        assert!(matches!(result, Observation::Invalid), "{valid}");
    }
}

#[test]
fn an_observation_slightly_ahead_counts_from_now() {
    let now = Utc::now();
    let seconds = TimeDelta::seconds;
    for ahead in [1, 59, 60] {
        assert_eq!(
            usable_until(now, now + seconds(ahead), now + seconds(100), 60, 90),
            Ok(now + seconds(60))
        );
    }
    assert_eq!(
        usable_until(now, now + seconds(61), now + seconds(100), 60, 90),
        Err(Error::Unavailable)
    );
}

#[test]
fn an_expiry_ends_at_the_exact_moment_whatever_the_observation_says() {
    let now = Utc::now();
    for observed in [now - TimeDelta::seconds(1), now + TimeDelta::seconds(30)] {
        let refused = usable_until(now, observed, now, 60, 90);
        assert_eq!(refused, Err(Error::Invalid));
        let last = now + TimeDelta::milliseconds(1);
        assert_eq!(usable_until(now, observed, last, 60, 90), Ok(last));
    }
}

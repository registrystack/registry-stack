// SPDX-License-Identifier: Apache-2.0
//! A run carried over an upgrade keeps its request and connects under the
//! rules of the active installation.
use super::{
    direct_http::{
        application, booking, booking_rules, certificates, direct, exchange, installed,
        live_booking, private_listener, receipt, request, serve, tls, Installation,
    },
    *,
};
use registry_platform_yaml::ExternalId;
use std::{collections::BTreeSet, time::Instant};
use tokio::net::TcpListener;

/// The host of `active` with one deployment carried over from `old`.
pub(super) fn carried(
    office: &Installation,
    old: Value,
    active: Value,
) -> Result<(Dispatch, Runtime)> {
    let (site, current) = office.load("active.yaml", active)?;
    let (earlier, prior) = office.load("earlier.yaml", old)?;
    let bound = carry(&site, earlier, &current, &prior, None)?;
    let revision = prior.plan.package().binding_revision().unwrap();
    let host = Dispatch {
        checks: Default::default(),
        site,
        by_revision: OnceLock::from(BTreeMap::from([(revision, bound)])),
    };
    Ok((host, prior))
}

/// A maintained project with one value of its manifest replaced.
pub(super) fn altered(source: &str, from: &str, to: &str) -> registry_flow_core::Project {
    let project =
        registry_flow_core::load(Path::new(env!("CARGO_MANIFEST_DIR")).join(source)).unwrap();
    let mut files = project.sources().clone();
    let manifest = String::from_utf8(files.remove("flow.yaml").unwrap()).unwrap();
    assert!(manifest.contains(from));
    files.insert("flow.yaml".into(), manifest.replace(from, to).into_bytes());
    registry_flow_core::load_sources(files).unwrap()
}

/// A read whose approved address is part of the request itself.
pub(super) fn search(link: &str) -> Installation {
    let project = altered(
        "../../products/flow/integration/http_requests/search",
        "http://directory.invalid",
        link,
    );
    Installation::new(project, "http-worker", "http")
}

pub(super) fn search_rules() -> Value {
    json!({"audience":"depot","operations":{"request":{"role":"http-worker","profile":"direct",
        "attemptTimeoutMilliseconds":2000,"variants":[{"settings":{"request":"search","version":"1"},
        "directHttp":{"enabled":true,"authentication":"none","destination":"unrestricted",
            "network":"private","transport":"private-network-plaintext",
            "allowedPrivateCidrs":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"],
            "effect":"read","recipient":"depot","purpose":"directory","methods":["SEARCH"],
            "connectTimeoutMilliseconds":500,"attemptTimeoutMilliseconds":2000,
            "maximumRequestBytes":1024,"maximumResponseBytes":256,"maximumRequestsPerMinute":60}}]}}})
}

pub(super) fn item() -> Value {
    json!({"item":"paper","privateTag":"local-only"})
}

pub(super) fn hours() -> Installation {
    let project = altered(
        "../../products/flow/examples/district-hours",
        "enquirer",
        "counter-intake",
    );
    Installation::new(project, "hours-reader", "partner")
}

pub(super) fn hours_rules(endpoint: &str, bytes: u32, milliseconds: u32) -> Value {
    json!({"endpoint":endpoint,"audience":"partner","operations":{"hours":{
        "role":"hours-reader","profile":"direct","attemptTimeoutMilliseconds":milliseconds,
        "variants":[{"settings":{"version":"1"},"external":{
            "allowedPrivateCidrs":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"],
            "maximumResponseBytes":bytes}}]}}})
}

pub(super) fn edited(mut provider: Value, fields: &[(&str, Value)]) -> Value {
    for (name, value) in fields {
        direct(&mut provider)[*name] = value.clone();
    }
    provider
}

const PARTNER: &str = "https://10.20.30.5";

#[tokio::test]
async fn an_earlier_request_keeps_its_digest_under_changed_connection_rules() {
    let office = booking();
    office.write("token", "synthetic");
    let old = booking_rules(PARTNER);
    let (before, runtime) = installed(&office, old.clone());
    let saved = request(&before, &runtime, application()).await;
    for fields in [
        vec![("allowedPrivateCidrs", json!(["10.20.30.5/32"]))],
        vec![("maximumRequestBytes", json!(1024))],
        vec![("maximumResponseBytes", json!(256))],
        vec![("maximumResponseBytes", json!(65536))],
        vec![("maximumRequestsPerMinute", json!(1))],
        vec![
            ("connectTimeoutMilliseconds", json!(100)),
            ("attemptTimeoutMilliseconds", json!(200)),
        ],
    ] {
        let active = edited(old.clone(), &fields);
        let (site, current) = office.load("active.yaml", active.clone()).unwrap();
        site.bind(&current, None, Deployment::Proposed, &mut None)
            .unwrap();
        let (host, prior) = carried(&office, old.clone(), active).unwrap();
        let mut request = saved.clone();
        // The two hosts read the same earlier installation from two files.
        request.binding_revision = prior.plan.package().binding_revision().unwrap();
        assert_eq!(request.binding_revision, saved.binding_revision);
        // A request is prepared once, so ask for the digest without the saved one.
        let prepared = request
            .protected
            .as_object_mut()
            .unwrap()
            .remove("prepared");
        assert!(prepared.is_some());
        assert_eq!(host.prepare(&request).await, Ok(prepared), "{fields:?}");
    }
}

#[test]
fn an_earlier_request_for_more_than_the_active_limits_can_still_be_carried() {
    // The approved request asks for an answer of up to 256 bytes.
    let office = search("http://10.20.30.5");
    let narrower = edited(
        search_rules(),
        &[
            ("maximumResponseBytes", json!(32)),
            ("connectTimeoutMilliseconds", json!(900)),
            ("attemptTimeoutMilliseconds", json!(700)),
            ("maximumRequestsPerMinute", json!(1)),
        ],
    );
    let (site, current) = office.load("active.yaml", narrower.clone()).unwrap();
    assert!(site
        .bind(&current, None, Deployment::Proposed, &mut None)
        .is_err());
    carried(&office, search_rules(), narrower).unwrap();
}

#[test]
fn what_an_earlier_request_says_must_still_match_the_active_installation() {
    let office = booking();
    let old = booking_rules(PARTNER);
    let mut path = old.clone();
    direct(&mut path)["protocol"]["lookupPath"] = json!("/other/{operationKey}");
    let mut proof = old.clone();
    direct(&mut proof)["protocol"]["retired"]["equals"] = json!("other");
    let mut profile = old.clone();
    profile["operations"]["book"]["tokenRef"] = json!("secret:file/other");
    for changed in [
        path,
        proof,
        profile,
        booking_rules("https://10.20.30.6"),
        edited(old.clone(), &[("methods", json!(["POST", "PUT"]))]),
        edited(old.clone(), &[("path", json!("/other"))]),
        edited(old.clone(), &[("purpose", json!("other"))]),
    ] {
        let result = carried(&office, old.clone(), changed.clone());
        assert_eq!(result.err(), Some(Error::Denied), "{changed}");
    }
}

#[test]
fn a_run_whose_connection_was_removed_is_refused_at_activation() {
    for (office, rules) in [
        (booking(), booking_rules(PARTNER)),
        (hours(), hours_rules("http://10.20.30.5", 4096, 3000)),
    ] {
        let refused = |remove: fn(&mut Site)| {
            let (mut active, current) = office.load("active.yaml", rules.clone()).unwrap();
            let (earlier, prior) = office.load("earlier.yaml", rules.clone()).unwrap();
            remove(&mut active);
            carry(&active, earlier, &current, &prior, None).err()
        };
        let provider = refused(|site| site.config.providers.clear());
        assert_eq!(provider, Some(Error::Incompatible));
        let operation = refused(|site| {
            for provider in site.config.providers.values_mut() {
                provider.operations.clear();
            }
        });
        assert_eq!(operation, Some(Error::Denied));
        let variant = refused(|site| {
            for provider in site.config.providers.values_mut() {
                for grant in provider.operations.values_mut() {
                    grant.variants.iter_mut().for_each(Vec::clear);
                }
            }
        });
        assert!(matches!(variant, Some(Error::Denied | Error::Incompatible)));
        carried(&office, rules.clone(), rules.clone()).unwrap();
    }
}

/// Three installations list one key each. Both earlier runs refuse all three.
#[test]
fn an_earlier_run_trusts_no_key_that_any_loaded_installation_revokes() {
    let office = booking();
    let load = |revoked: &[&String]| {
        let rules = booking_rules(PARTNER);
        let (mut site, _) = office.load("installation.yaml", rules).unwrap();
        let mut evidence = crate::evidence::installation_fixture();
        evidence["revokedKeyIds"] = json!(revoked);
        for provider in site.config.providers.values_mut() {
            for grant in provider.operations.values_mut() {
                for variant in grant.variants.iter_mut().flatten() {
                    variant.evidence = Some(serde_json::from_value(evidence.clone()).unwrap());
                }
            }
        }
        site
    };
    let keys = ["A", "E", "I"].map(|text| text.repeat(43));
    let mut earlier = [load(&[&keys[0]]), load(&[&keys[1]])];
    let active = load(&[&keys[2]]);
    share_revoked_keys(&active, &mut earlier);
    let every = BTreeSet::from(keys.clone());
    for site in &earlier {
        let revoked: Vec<_> = site
            .evidence()
            .map(crate::evidence::Config::revoked_keys)
            .collect();
        assert_eq!(revoked, std::slice::from_ref(&every));
    }
    // A new run follows the list that the operator approved for it.
    let own = active.evidence().next().unwrap().revoked_keys();
    assert_eq!(own, BTreeSet::from([keys[2].clone()]));
    // A key listed by mistake counts again without the installation that did.
    let mut earlier = [load(&[])];
    share_revoked_keys(&load(&[]), &mut earlier);
    assert!(earlier[0].evidence().all(|e| e.revoked_keys().is_empty()));
}

/// The keys of another service never reach an earlier run.
#[test]
fn an_earlier_run_takes_the_keys_of_the_same_service_and_operation_only() {
    let office = booking();
    let load = |endpoint: &str, digest: &str| {
        let (mut site, _) = office
            .load("installation.yaml", booking_rules(endpoint))
            .unwrap();
        let mut evidence = crate::evidence::installation_fixture();
        evidence["jwksDigest"] = json!(digest);
        for provider in site.config.providers.values_mut() {
            for grant in provider.operations.values_mut() {
                for variant in grant.variants.iter_mut().flatten() {
                    variant.evidence = Some(serde_json::from_value(evidence.clone()).unwrap());
                }
            }
        }
        site
    };
    let digests = [b"earlier", b"current"].map(|text| cfg::sha256_uri(text));
    let followed = |active: &Site| {
        let mut earlier = load(PARTNER, &digests[0]);
        earlier.follow(active).unwrap();
        let evidence = earlier.evidence().next().unwrap();
        evidence.active_key_set().map(str::to_owned)
    };
    let same = load(PARTNER, &digests[1]);
    assert_eq!(followed(&same), Some(digests[1].clone()));
    assert_eq!(followed(&load("https://10.20.30.6", &digests[1])), None);
    let other: [fn(&mut Provider); 2] = [
        |provider| provider.audience = None,
        |provider| provider.provider = ExternalId::new("other").unwrap(),
    ];
    for change in other {
        let mut active = load(PARTNER, &digests[1]);
        active.config.providers.values_mut().for_each(change);
        assert_eq!(followed(&active), None);
    }
    let mut without = load(PARTNER, &digests[1]);
    for provider in without.config.providers.values_mut() {
        for grant in provider.operations.values_mut() {
            for variant in grant.variants.iter_mut().flatten() {
                variant.evidence = None;
            }
        }
    }
    assert_eq!(followed(&without), None);
}

/// The operator reads which key to correct, and how.
#[test]
fn two_keys_with_one_id_are_named_by_their_operation() {
    let office = booking();
    let (mut site, _) = office
        .load("installation.yaml", booking_rules(PARTNER))
        .unwrap();
    let pinned = |name: &str, x: &str| {
        let key = json!({"kty":"EC","crv":"P-256","alg":"ES256","kid":"A".repeat(43),
            "x":x.repeat(43),"y":"A".repeat(43)});
        let set = json!({"keys":[key]}).to_string();
        office.write(name, &set);
        let mut evidence = crate::evidence::installation_fixture();
        evidence["jwksRef"] = json!(format!("secret:file/{name}"));
        evidence["jwksDigest"] = json!(cfg::sha256_uri(set.as_bytes()));
        serde_json::from_value::<crate::evidence::Config>(evidence).unwrap()
    };
    for (later, ambiguous) in [("A", false), ("E", true)] {
        let mut evidence = pinned("earlier-keys", "A");
        evidence.follow(&pinned("active-keys", later));
        for provider in site.config.providers.values_mut() {
            for grant in provider.operations.values_mut() {
                for variant in grant.variants.iter_mut().flatten() {
                    variant.evidence = Some(evidence.clone());
                }
            }
        }
        let problem = site.key_problem();
        assert_eq!(problem.is_some(), ambiguous);
        if let Some(problem) = problem {
            for part in ["inspection.book", &"A".repeat(43), "needs a new ID"] {
                assert!(problem.message.contains(part), "{}", problem.message);
            }
            assert!(problem.path.ends_with("/evidence/jwksRef"));
        }
    }
}

#[test]
fn a_range_without_the_configured_address_is_refused_at_activation() {
    let office = booking();
    let ranges = [("allowedPrivateCidrs", json!(["10.20.30.6/32"]))];
    let active = edited(booking_rules(PARTNER), &ranges);
    // The active installation does not load, so no run is carried into it.
    assert_eq!(
        office.load("active.yaml", active).err(),
        Some(Error::Denied)
    );
}

/// The approved address is part of this request, so only a call can show that
/// the active installation no longer allows it.
#[tokio::test]
async fn a_destination_outside_the_active_ranges_is_denied_before_a_connection() {
    let office = search("http://10.20.30.5");
    let (before, runtime) = installed(&office, search_rules());
    let request = request(&before, &runtime, item()).await;
    let ranges = [("allowedPrivateCidrs", json!(["10.20.30.6/32"]))];
    let (host, _) = carried(&office, search_rules(), edited(search_rules(), &ranges)).unwrap();
    assert_eq!(host.access(&request).await, Err(Error::Denied));
    // A connection to this address would end as not sent, never as denied.
    let observed = host.observe(&request, Mode::Dispatch, None).await;
    assert!(matches!(observed, Observation::Denied));
}

#[tokio::test]
async fn every_attempt_of_a_carried_run_ends_at_the_active_time_limit() {
    let office = hours();
    let old = hours_rules("http://10.20.30.5", 4096, 3000);
    let input = json!({"district":"north","period":"am"});
    let never = std::future::pending::<()>;
    let (host, runtime) = installed(&office, old.clone());
    let request = request(&host, &runtime, input).await;
    let waiting = timeout(
        Duration::from_millis(300),
        host.within(&request, 1, never()),
    );
    assert!(waiting.await.is_err());
    let active = hours_rules("http://10.20.30.5", 4096, 50);
    let (host, _) = carried(&office, old, active).unwrap();
    let ended = timeout(Duration::from_secs(2), host.within(&request, 1, never()));
    assert_eq!(ended.await.unwrap(), Err(Error::Unavailable));
}

pub(super) async fn plain(listener: &TcpListener, delay: u64, body: &str) -> String {
    let (socket, _) = listener.accept().await.unwrap();
    serve(socket, Duration::from_millis(delay), 200, body.into()).await
}

#[tokio::test]
#[ignore = "requires a disposable private listener"]
async fn a_carried_read_uses_the_active_answer_size_and_time_limit() {
    let listener = private_listener().await;
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let body = json!({"available":true,"padding":"a".repeat(200)}).to_string();
    let hours_input = json!({"district":"north","period":"am"});
    let search_body = json!({"note":"in stock","padding":"a".repeat(100)}).to_string();
    let limited = |bytes: u32, milliseconds: u32| {
        edited(
            search_rules(),
            &[
                ("maximumResponseBytes", json!(bytes)),
                ("attemptTimeoutMilliseconds", json!(milliseconds)),
                ("connectTimeoutMilliseconds", json!(milliseconds)),
            ],
        )
    };
    let read = |bytes, milliseconds| hours_rules(&endpoint, bytes, milliseconds);
    // Earlier rules, active rules, delay of the peer and the outcome.
    let cases = [
        (read(4096, 3000), read(64, 3000), 0, "unknown"),
        (read(64, 3000), read(4096, 3000), 0, "confirmed"),
        (read(4096, 3000), read(4096, 300), 900, "unknown"),
        (read(4096, 3000), read(4096, 3000), 900, "confirmed"),
        (limited(256, 2000), limited(64, 2000), 0, "unknown"),
        (limited(256, 2000), limited(256, 300), 900, "unknown"),
        (limited(256, 2000), limited(256, 2000), 900, "confirmed"),
    ];
    for (index, (old, active, delay, expected)) in cases.into_iter().enumerate() {
        let (office, input, body) = if index < 4 {
            (hours(), hours_input.clone(), &body)
        } else {
            (search(&endpoint), item(), &search_body)
        };
        let (host, runtime) = carried(&office, old, active).unwrap();
        let request = request(&host, &runtime, input).await;
        let started = Instant::now();
        let call = async {
            let observed = host.observe(&request, Mode::Dispatch, None).await;
            (observed, started.elapsed())
        };
        let peer = async {
            let sent = plain(&listener, delay, body).await;
            (sent, started.elapsed())
        };
        let ((observed, elapsed), (sent, replied)) = tokio::join!(call, peer);
        assert!(!sent.is_empty());
        let seen = match observed {
            Observation::Confirmed { .. } => "confirmed",
            Observation::Invalid => "invalid",
            Observation::Unknown => "unknown",
            _ => "other",
        };
        assert_eq!(seen, expected, "case {index}");
        // A call that meets its time limit does not wait for the late reply.
        if expected == "unknown" && delay > 0 {
            assert!(elapsed < replied, "case {index}: {elapsed:?}, {replied:?}");
        }
    }
}

#[tokio::test]
#[ignore = "requires a disposable private listener"]
async fn carried_and_new_requests_share_the_active_request_limit() {
    let listener = private_listener().await;
    let office = search(&format!("http://{}", listener.local_addr().unwrap()));
    let one = edited(search_rules(), &[("maximumRequestsPerMinute", json!(1))]);
    let (host, runtime) = carried(&office, search_rules(), one.clone()).unwrap();
    let (_, current) = office.load("active.yaml", one).unwrap();
    let bound = host
        .site
        .bind(&current, None, Deployment::Current, &mut None)
        .unwrap();
    let mut owners = host.by_revision.into_inner().unwrap();
    owners.insert(current.plan.package().binding_revision().unwrap(), bound);
    assert_eq!(owners.len(), 2);
    let host = Dispatch {
        checks: Default::default(),
        site: host.site,
        by_revision: OnceLock::from(owners),
    };
    let first = request(&host, &current, item()).await;
    let body = json!({"note":"in stock"}).to_string();
    let (observed, _) = tokio::join!(
        host.observe(&first, Mode::Dispatch, None),
        plain(&listener, 0, &body)
    );
    assert!(matches!(observed, Observation::Confirmed { .. }));
    let second = request(&host, &runtime, item()).await;
    let observed = host.observe(&second, Mode::Dispatch, None).await;
    assert!(!matches!(observed, Observation::Confirmed { .. }));
    let quiet = timeout(Duration::from_millis(100), listener.accept());
    assert!(quiet.await.is_err());
}

/// It ends after the time limit of the operation and knows that nothing left.
struct LateAnswer;

#[async_trait::async_trait]
impl Owner for LateAnswer {
    async fn permits(&self, _request: &Invocation) -> bool {
        true
    }

    async fn access(&self, _: &Invocation) -> Result<()> {
        sleep(Duration::from_millis(500)).await;
        Ok(())
    }

    async fn prepare(&self, _: &Invocation) -> Result<Option<Value>> {
        sleep(Duration::from_millis(500)).await;
        Ok(None)
    }

    async fn observe(
        &self,
        _request: &Invocation,
        _mode: Mode,
        _accepted: Option<&Acceptance>,
    ) -> Observation {
        sleep(Duration::from_millis(300)).await;
        Observation::NotDispatched
    }
}

/// A direct call ends by itself. A second time limit around it would turn a
/// call that never left into an unclear one.
#[tokio::test]
async fn a_carried_direct_call_says_itself_whether_it_left() {
    let office = booking();
    office.write("token", "synthetic");
    let rules = booking_rules(PARTNER);
    let mut brief = edited(
        rules.clone(),
        &[
            ("connectTimeoutMilliseconds", json!(100)),
            ("attemptTimeoutMilliseconds", json!(100)),
        ],
    );
    brief["operations"]["book"]["attemptTimeoutMilliseconds"] = json!(100);
    let (host, prior) = carried(&office, rules, brief).unwrap();
    let request = request(&host, &prior, application()).await;
    let package = prior.plan.package();
    let revision = package.binding_revision().unwrap();
    let mut owner = ProductOwner::new(package, &revision).unwrap();
    let process = request.protected["process"].as_str().unwrap();
    let step = request.protected["step"].as_str().unwrap();
    let step = &prior.plan.checked().processes[process].steps[step];
    owner
        .install_component(process, step, Arc::new(LateAnswer))
        .unwrap();
    let mut owners = host.by_revision.into_inner().unwrap();
    owners.get_mut(&revision).unwrap().owner = owner;
    let host = Dispatch {
        checks: Default::default(),
        site: host.site,
        by_revision: OnceLock::from(owners),
    };
    // A lookup without its original route has no answer before the check.
    assert!(matches!(
        host.observe(&request, Mode::Lookup, None).await,
        Observation::Unknown
    ));
    // Access and preparation still obey the active installation's limit.
    assert_eq!(host.access(&request).await, Err(Error::Unavailable));
    assert_eq!(host.prepare(&request).await, Err(Error::Denied));
    let mut unprepared = request.clone();
    assert!(unprepared
        .protected
        .as_object_mut()
        .unwrap()
        .remove("prepared")
        .is_some());
    assert_eq!(host.prepare(&unprepared).await, Err(Error::Unavailable));
    let observed = host.observe(&request, Mode::Dispatch, None).await;
    assert!(matches!(observed, Observation::NotDispatched));
}

/// The peer takes the connection and never answers the handshake.
#[tokio::test]
#[ignore = "requires disposable TLS fixture"]
async fn a_carried_call_that_never_connects_in_time_counts_as_not_sent() {
    let (office, rules, listener) = live_booking().await;
    let (before, runtime) = installed(&office, rules.clone());
    let first = request(&before, &runtime, application()).await;
    let brief = edited(rules.clone(), &[("connectTimeoutMilliseconds", json!(100))]);
    let (host, _) = carried(&office, rules, brief).unwrap();
    let silent = async {
        let _connection = listener.accept().await.unwrap();
        sleep(Duration::from_millis(400)).await;
    };
    let (observed, ()) = tokio::join!(host.observe(&first, Mode::Dispatch, None), silent);
    assert!(matches!(observed, Observation::NotDispatched));
}

#[tokio::test]
#[ignore = "requires disposable TLS fixture"]
async fn a_carried_write_trusts_only_the_active_certificates() {
    let (office, rules, listener) = live_booking().await;
    // The certificate of the peer is no authority for itself.
    office.write("other.pem", certificates("server.pem"));
    let other = edited(
        rules.clone(),
        &[("caBundleRef", json!("secret:file/other.pem"))],
    );
    let (before, runtime) = installed(&office, other.clone());
    let first = request(&before, &runtime, application()).await;
    let (host, _) = carried(&office, other.clone(), rules.clone()).unwrap();
    let reply = receipt(&first, chrono::Utc::now(), 12);
    let (observed, sent) =
        exchange(&host, &listener, &first, Mode::Dispatch, None, (202, reply)).await;
    assert!(matches!(observed, Observation::Accepted(_)));
    assert_eq!(sent, "POST");
    let (before, runtime) = installed(&office, rules.clone());
    let second = request(&before, &runtime, application()).await;
    let (host, _) = carried(&office, rules, other).unwrap();
    let (observed, sent) = tokio::join!(host.observe(&second, Mode::Dispatch, None), async {
        let (socket, _) = listener.accept().await.unwrap();
        tls().accept(socket).await.is_ok()
    });
    assert!(matches!(
        observed,
        Observation::Unknown | Observation::Denied
    ));
    assert!(
        !sent,
        "the request reached a peer outside the active certificates"
    );
}

// SPDX-License-Identifier: Apache-2.0
use super::*;
use registry_documents_client::ActorKind;
use registry_notifications_client::Recipient;

#[test]
fn a_notice_waits_until_its_own_list_says_where_the_person_signs_in() {
    let own = "https://issuer.example.test";
    let provider = "https://provider.example.test";
    let person = |subject: &str, issuer: Option<&str>| GranteeRef {
        sign_in_issuer: issuer.map(|issuer| ExternalId::new(issuer).unwrap()),
        subject: ExternalId::new(subject).unwrap(),
        kind: ActorKind::Human,
    };
    // The claims are {"iss":"https://issuer.example.test"}. Nothing here verifies them.
    let token =
        BearerToken::new("e30.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLnRlc3QifQ.c2ln").unwrap();
    let check = |grant: (&str, Option<&str>), listed: (&str, Option<&str>)| {
        same_reader(
            &person(grant.0, grant.1),
            &person(listed.0, listed.1),
            &token,
        )
        .ok()
    };
    // Both name the same person. The store leaves out the token's own issuer.
    for (grant, listed) in [
        (Some(provider), Some(provider)),
        (None, Some(own)),
        (None, None),
    ] {
        assert_eq!(check(("mara", grant), ("mara", listed)), Some(true));
    }
    // Only the list of the notice lacks the issuer. An operator can add it.
    assert_eq!(check(("mara", Some(provider)), ("mara", None)), Some(false));
    // The list names somebody else. No setting that is missing explains that.
    for (grant, listed) in [
        (("mara", Some(provider)), ("mara", Some(own))),
        (("mara", None), ("mara", Some(provider))),
        (("mara", Some(provider)), ("ada", None)),
        (("mara", None), ("ada", None)),
    ] {
        assert_eq!(check(grant, listed), None, "{grant:?} {listed:?}");
    }
}

#[test]
fn prevention_binds_the_original_keys_and_cannot_replace_either_acceptance() {
    let trace = Trace {
        step: "send".into(),
        operation: "mail.send".into(),
        key: digest(&"original").unwrap(),
        scope: digest(&"run").unwrap(),
        request: digest(&"prepared").unwrap(),
    };
    let template = Template::new(
        "desk",
        "return",
        "1",
        "en",
        ResultKind::Independent,
        Transport::SmsReports,
        Evidence::Delivered,
    )
    .unwrap();
    let effect = Effect {
        institution: "service",
        run: "filing",
        element: &trace.key,
        operation: &trace.operation,
        destination: "messages",
    };
    let notice = template
        .message(
            effect,
            &trace.request,
            &Recipient::Phone("+12025550129".into()),
            json!({"instructions":"Private synthetic notice."}),
            None,
        )
        .unwrap();
    let Observation::Closed { evidence } = trace.prevented(&notice, None, None).unwrap() else {
        panic!("prevention must close")
    };
    assert_eq!(
        evidence,
        json!({"prevented":true,"key":trace.key,"messageKey":notice.key(),"requestDigest":notice.digest()})
    );
    let receipt = json!({"receipt":"prior"});
    let saved = Acceptance {
        binding: receipt.clone(),
        created_at: "2026-03-15T10:00:00Z".parse().unwrap(),
        available_until: "2026-03-15T12:00:00Z".parse().unwrap(),
        due_at: None,
    };
    assert!(trace.prevented(&notice, Some(&saved), None).is_err());
    assert!(trace.prevented(&notice, None, Some(&receipt)).is_err());
}

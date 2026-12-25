// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::assets::{checksum_for, verify_bytes};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

/// Every release that has the `rstack` program and is public today.
const RELEASES: [&str; 20] = [
    "v0.44.0", "v0.45.0", "v0.46.0", "v0.47.0", "v0.48.0", "v0.49.0", "v0.50.0", "v0.51.0",
    "v0.52.0", "v0.53.0", "v0.54.0", "v0.55.0", "v0.55.1", "v0.56.0", "v0.56.1", "v0.57.0",
    "v0.58.0", "v0.59.0", "v0.60.0", "v0.61.0",
];

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/publisher")
}

fn list(release: &str) -> Vec<u8> {
    fs::read(fixtures().join(release).join("SHA256SUMS")).unwrap()
}

fn bundle(release: &str) -> Vec<u8> {
    fs::read(
        fixtures()
            .join(release)
            .join(format!("registry-stack-{release}-SHA256SUMS.sigstore.json")),
    )
    .unwrap()
}

fn time(text: &str) -> Timestamp {
    text.parse().unwrap()
}

/// A day after the newest fixture was signed.
fn later() -> Timestamp {
    time("2026-12-25T00:00:00Z")
}

fn check_at(now: Timestamp, list: &[u8], bundle: &[u8]) -> Result<Timestamp, Refusal> {
    check_with(
        TRUSTED_ROOT,
        SIGNER_IDENTITY,
        SIGNER_ISSUER,
        now,
        list,
        bundle,
    )
}

/// A list and its good bundle from another project.
fn other_project() -> (Vec<u8>, Vec<u8>) {
    let list = fixtures().join("other-project/trivy_0.77.0_checksums.txt");
    let bundle = list.with_extension("txt.sigstore.json");
    (fs::read(list).unwrap(), fs::read(bundle).unwrap())
}

/// Check with the name of the workflow that signed `other_project`.
fn check_as_other_project(list: &[u8], bundle: &[u8]) -> Result<Timestamp, Refusal> {
    let identity = "https://github.com/aquasecurity/trivy/.github/workflows/\
                    reusable-release.yaml@refs/tags/v0.77.0";
    check_with(TRUSTED_ROOT, identity, SIGNER_ISSUER, later(), list, bundle)
}

/// Check the newest release against a changed trust root.
fn check_with_root(change: impl FnOnce(&mut Value)) -> Result<Timestamp, Refusal> {
    let mut root: Value = serde_json::from_str(TRUSTED_ROOT).unwrap();
    change(&mut root);
    check_with(
        &root.to_string(),
        SIGNER_IDENTITY,
        SIGNER_ISSUER,
        later(),
        &list("v0.61.0"),
        &bundle("v0.61.0"),
    )
}

/// The library reason of a refusal that says "cannot confirm".
fn reason(result: Result<Timestamp, Refusal>) -> String {
    match result {
        Err(Refusal::Unconfirmed(reason)) => reason,
        other => panic!("expected an unconfirmed signature, got {other:?}"),
    }
}

fn claims() -> FulcioCiClaims {
    let bundle = Bundle::from_json(std::str::from_utf8(&bundle("v0.61.0")).unwrap()).unwrap();
    parse_certificate_info(bundle.signing_certificate().unwrap())
        .unwrap()
        .ci_claims
}

#[test]
fn the_newest_public_release_is_accepted() {
    let signed = check(&list("v0.61.0"), &bundle("v0.61.0")).unwrap();
    assert_eq!(signed.strftime("%Y-%m-%d").to_string(), "2026-12-24");
}

#[test]
fn every_public_release_with_rstack_is_accepted() {
    let mut previous = Timestamp::UNIX_EPOCH;
    for release in RELEASES {
        let signed = check(&list(release), &bundle(release))
            .unwrap_or_else(|refusal| panic!("{release}: {refusal:?}"));
        assert!(signed > previous, "{release} was signed at {signed}");
        previous = signed;
    }
}

#[test]
fn one_changed_byte_in_the_signature_is_refused() {
    let mut value: Value = serde_json::from_slice(&bundle("v0.61.0")).unwrap();
    let text = value["messageSignature"]["signature"].as_str().unwrap();
    let mut signature = STANDARD.decode(text).unwrap();
    *signature.last_mut().unwrap() ^= 1;
    value["messageSignature"]["signature"] = STANDARD.encode(signature).into();
    reason(check_at(
        later(),
        &list("v0.61.0"),
        &serde_json::to_vec(&value).unwrap(),
    ));
}

#[test]
fn one_changed_digest_in_the_list_is_refused() {
    let mut changed = list("v0.61.0");
    changed[0] = if changed[0] == b'0' { b'1' } else { b'0' };
    let reason = reason(check_at(later(), &changed, &bundle("v0.61.0")));
    assert!(reason.contains("does not match"), "{reason}");
}

#[test]
fn a_bundle_that_is_not_a_bundle_is_refused() {
    for bytes in [&b""[..], b"{}", b"<html>Not Found</html>", b"\xff\xfe"] {
        reason(check_at(later(), &list("v0.61.0"), bytes));
    }
}

#[test]
fn a_good_signature_of_another_project_is_refused() {
    let (list, bundle) = other_project();
    let reason = reason(check_at(later(), &list, &bundle));
    assert!(reason.contains("identity mismatch"), "{reason}");
    // The signature itself is good. Only the signer is another one.
    assert_eq!(
        check_as_other_project(&list, &bundle),
        Err(Refusal::OtherJob)
    );
}

#[test]
fn another_job_is_named_also_when_the_bundle_has_another_fault() {
    let (list, bundle) = other_project();
    let mut value: Value = serde_json::from_slice(&bundle).unwrap();
    value["verificationMaterial"]["timestampVerificationData"]["rfc3161Timestamps"]
        .as_array_mut()
        .unwrap()
        .push(json!({"signedTimestamp": STANDARD.encode("not a timestamp")}));
    let bundle = serde_json::to_vec(&value).unwrap();
    assert_eq!(
        check_as_other_project(&list, &bundle),
        Err(Refusal::OtherJob)
    );
}

#[test]
fn another_repository_workflow_or_branch_is_refused() {
    for identity in [
        "https://github.com/registrystack/other/.github/workflows/release.yml@refs/heads/main",
        "https://github.com/registrystack/registry-stack/.github/workflows/ci.yml@refs/heads/main",
        "https://github.com/registrystack/registry-stack/.github/workflows/release.yml@refs/heads/x",
        "https://github.com/registrystack/registry-stack/.github/workflows/release.yml@refs/tags/main",
    ] {
        let reason = reason(check_with(
            TRUSTED_ROOT,
            identity,
            SIGNER_ISSUER,
            later(),
            &list("v0.61.0"),
            &bundle("v0.61.0"),
        ));
        assert!(reason.contains("identity mismatch"), "{identity}: {reason}");
    }
}

#[test]
fn an_older_release_offered_as_a_newer_one_is_refused() {
    // The bundle of one release does not fit the list of another release.
    let reason = reason(check_at(later(), &list("v0.61.0"), &bundle("v0.60.0")));
    assert!(reason.contains("does not match"), "{reason}");
    // A complete older pair is a good pair. Its list has no manifest of the
    // newer release, and it refuses the newer manifest under any name.
    let old = list("v0.60.0");
    check_at(later(), &old, &bundle("v0.60.0")).unwrap();
    let wanted = "registry-stack-v0.61.0-release-manifest.json";
    assert_eq!(
        checksum_for(&old, wanted),
        Err(format!("SHA256SUMS omits {wanted}"))
    );
    let offered = "registry-stack-v0.60.0-release-manifest.json";
    let manifest = fs::read(fixtures().join("v0.61.0").join(wanted)).unwrap();
    verify_bytes(offered, &manifest, &checksum_for(&old, offered).unwrap()).unwrap_err();
}

#[test]
fn the_claims_of_every_public_release_name_the_signing_job() {
    for release in RELEASES {
        let bundle = Bundle::from_json(std::str::from_utf8(&bundle(release)).unwrap()).unwrap();
        let certificate = parse_certificate_info(bundle.signing_certificate().unwrap()).unwrap();
        assert_eq!(check_claims(&certificate.ci_claims), Ok(()), "{release}");
    }
}

#[test]
fn a_missing_or_different_claim_is_refused() {
    type Claim = fn(&mut FulcioCiClaims) -> &mut Option<String>;
    let required: [(&str, Claim); 3] = [
        ("repository id", |claims| {
            &mut claims.source_repository_identifier
        }),
        ("owner id", |claims| {
            &mut claims.source_repository_owner_identifier
        }),
        ("runner", |claims| &mut claims.runner_environment),
    ];
    assert_eq!(check_claims(&claims()), Ok(()));
    for (name, claim) in required {
        for value in [None, Some(String::new()), Some("other".to_owned())] {
            let mut changed = claims();
            *claim(&mut changed) = value.clone();
            assert_eq!(
                check_claims(&changed),
                Err(Refusal::OtherJob),
                "{name} {value:?}"
            );
        }
    }
}

#[test]
fn a_deployment_environment_is_refused() {
    for environment in ["production", ""] {
        let mut changed = claims();
        changed.deployment_environment = Some(environment.to_owned());
        assert_eq!(check_claims(&changed), Err(Refusal::OtherJob));
    }
}

#[test]
fn a_log_that_the_trust_root_does_not_name_is_not_confirmed() {
    let reason = reason(check_with_root(|root| {
        let logs = root["tlogs"].as_array_mut().unwrap();
        logs.retain(|log| log["baseUrl"] != "https://rekor.sigstore.dev");
        assert!(!logs.is_empty());
    }));
    assert!(reason.contains("unknown transparency log"), "{reason}");
}

#[test]
fn a_certificate_authority_that_the_trust_root_does_not_name_is_not_confirmed() {
    let reason = reason(check_with_root(|root| {
        let authorities = root["certificateAuthorities"].as_array_mut().unwrap();
        assert!(authorities.len() > 1);
        authorities.truncate(1);
    }));
    assert!(
        reason.contains("no trusted certificate authority"),
        "{reason}"
    );
}

#[test]
fn a_certificate_log_that_the_trust_root_does_not_name_is_not_confirmed() {
    let reason = reason(check_with_root(|root| {
        let logs = root["ctlogs"].as_array_mut().unwrap();
        assert!(logs.len() > 1);
        logs.truncate(1);
    }));
    assert!(
        reason.contains("SCT signature verification failed"),
        "{reason}"
    );
}

#[test]
fn a_changed_log_proof_is_not_confirmed() {
    let mut value: Value = serde_json::from_slice(&bundle("v0.61.0")).unwrap();
    value["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["hashes"]
        .as_array_mut()
        .unwrap()
        .swap(0, 1);
    let reason = reason(check_at(
        later(),
        &list("v0.61.0"),
        &serde_json::to_vec(&value).unwrap(),
    ));
    assert!(
        reason.contains("inclusion proof verification failed"),
        "{reason}"
    );
}

#[test]
fn another_issuer_is_refused() {
    let reason = reason(check_with(
        TRUSTED_ROOT,
        SIGNER_IDENTITY,
        "https://accounts.google.com",
        later(),
        &list("v0.61.0"),
        &bundle("v0.61.0"),
    ));
    assert!(reason.contains("issuer mismatch"), "{reason}");
}

#[test]
fn a_clock_before_the_signature_is_named() {
    let (list, bundle) = (list("v0.61.0"), bundle("v0.61.0"));
    let signed = check_at(later(), &list, &bundle).unwrap();
    for now in ["1970-01-01T00:00:00Z", "2024-01-01T00:00:00Z"] {
        match check_at(time(now), &list, &bundle) {
            Err(Refusal::Clock {
                now: seen,
                signed: named,
            }) => {
                assert_eq!(seen, time(now));
                assert_eq!(
                    named.strftime("%Y-%m-%d").to_string(),
                    signed.strftime("%Y-%m-%d").to_string()
                );
            }
            other => panic!("unexpected result at {now}: {other:?}"),
        }
    }
    let second = SignedDuration::from_secs(1);
    assert_eq!(check_clock(signed, signed), Ok(()));
    assert_eq!(
        check_clock(signed - second, signed),
        Err(Refusal::Clock {
            now: signed - second,
            signed
        })
    );
}

#[test]
fn a_release_older_than_sixty_days_gets_a_warning() {
    let signed = time("2026-01-01T00:00:00Z");
    for (now, days) in [
        ("2026-01-01T00:00:00Z", None),
        ("2026-03-02T00:00:00Z", None),
        ("2026-03-02T00:00:01Z", Some(60)),
        ("2026-08-30T12:00:00Z", Some(241)),
        // A clock before the signature is refused elsewhere, so it is no age.
        ("2025-01-01T00:00:00Z", None),
    ] {
        assert_eq!(old_release_days(time(now), signed), days, "{now}");
    }
}

#[test]
fn an_age_depends_on_the_clock() {
    let (now, signed) = (time("2046-12-24T00:00:00Z"), time("2026-12-24T00:00:00Z"));
    assert_eq!(
        old_release_text(now, signed).unwrap(),
        "This release is 7305 days old, if this server's clock is right. \
         Security fixes are only in the newest release. \
         Check the release page: https://github.com/registrystack/registry-stack/releases"
    );
    assert_eq!(old_release_text(signed, signed), None);
}

#[test]
fn an_unconfirmed_release_names_the_way_to_check_it_elsewhere() {
    let refusal = Refusal::Unconfirmed("reason of the library".into());
    let installer = "bash rstack-v0.63.0-install.sh --asset-dir DIR breg evidence";

    let text = refusal_text(&refusal, "v0.63.0", Some(installer));

    assert_eq!(
        text,
        "rstack cannot confirm who published v0.63.0. Nothing was changed.\n\
         Do not install these files yet. On another computer, check them with the current cosign:\n  \
         cosign verify-blob SHA256SUMS \
         --bundle registry-stack-v0.63.0-SHA256SUMS.sigstore.json \
         --certificate-identity https://github.com/registrystack/registry-stack/.github/workflows/release.yml@refs/heads/main \
         --certificate-oidc-issuer https://token.actions.githubusercontent.com\n\
         If cosign refuses, report it: https://github.com/registrystack/registry-stack/blob/main/SECURITY.md\n\
         If cosign accepts, check the files against SHA256SUMS. This rstack is then too old. Run:\n  \
         bash rstack-v0.63.0-install.sh --asset-dir DIR breg evidence\n\
         Detail: reason of the library"
    );
    // The installer of the same release would bring the same rstack.
    let own = refusal_text(&refusal, "v0.63.0", None);
    assert!(own.contains("this rstack has a fault"), "{own}");
    assert!(!own.contains("install.sh"), "{own}");
}

#[test]
fn a_release_signed_by_another_job_must_not_be_installed() {
    assert_eq!(
        refusal_text(&Refusal::OtherJob, "v0.63.0", Some("bash install.sh")),
        "v0.63.0 is signed, but not by the job that signs our releases. Nothing was changed.\n\
         Do not install these files, also not by hand. \
         Report it: https://github.com/registrystack/registry-stack/blob/main/SECURITY.md"
    );
}

#[test]
fn a_clock_refusal_shows_two_different_times() {
    let text = |now: &str| {
        let (now, signed) = (time(now), time("2026-12-24T00:15:45Z"));
        refusal_text(&Refusal::Clock { now, signed }, "v0.61.0", None)
    };
    let years = text("2024-01-01T10:00:00Z");
    assert!(
        years.starts_with(
            "This server's clock says 2024-01-01, but the release says it was signed on 2026-12-24."
        ),
        "{years}"
    );
    assert!(years.contains("If the clock is right, do not use these files."));
    let minutes = text("2026-12-24T00:10:00Z");
    assert!(
        minutes.contains("2026-12-24T00:10:00Z") && minutes.contains("2026-12-24T00:15:45Z"),
        "{minutes}"
    );
}

#[test]
fn a_missing_bundle_is_named_with_the_place_to_get_it() {
    let local = missing_text("v0.63.0", Some(Path::new("/srv/files")));
    assert!(
        local.starts_with(
            "The file registry-stack-v0.63.0-SHA256SUMS.sigstore.json is missing from /srv/files."
        ),
        "{local}"
    );
    assert!(local.contains("/releases/tag/v0.63.0"), "{local}");
    let online = missing_text("v0.63.0", None);
    assert!(online.contains("do not use this one"), "{online}");
}

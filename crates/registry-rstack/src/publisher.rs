// SPDX-License-Identifier: Apache-2.0
//! Checks offline that the release workflow of this repository signed a release.
//!
//! The signature covers `SHA256SUMS`, and `SHA256SUMS` covers every file of the
//! release. The check needs the list, its Sigstore bundle and the trust root
//! compiled into this program. It never opens a network connection.

use jiff::{SignedDuration, Timestamp};
use sigstore_verify::crypto::{parse_certificate_info, FulcioCiClaims};
use sigstore_verify::trust_root::TrustedRoot;
use sigstore_verify::types::Bundle;
use sigstore_verify::{Error, IdentityMatcher, TransparencyLogError, VerificationPolicy, Verifier};
use std::fmt;
use std::path::Path;

/// The workflow and branch that sign a release.
pub const SIGNER_IDENTITY: &str =
    "https://github.com/registrystack/registry-stack/.github/workflows/release.yml@refs/heads/main";
/// The identity provider that names the workflow.
pub const SIGNER_ISSUER: &str = "https://token.actions.githubusercontent.com";

const REPOSITORY_ID: &str = "1279620226";
const REPOSITORY_OWNER_ID: &str = "289587372";
// The signing job runs on a GitHub-hosted runner and declares no deployment environment.
const RUNNER_ENVIRONMENT: &str = "github-hosted";
const DEPLOYMENT_ENVIRONMENT: Option<&str> = None;

const REPOSITORY: &str = "https://github.com/registrystack/registry-stack";

const TRUSTED_ROOT: &str = include_str!("../sigstore/trusted_root.json");

/// A release older than this gets a warning.
const OLD_RELEASE_DAYS: i64 = 60;

/// Why a release is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The signature could not be confirmed. The text is the reason of the library.
    Unconfirmed(String),
    /// The certificate names another job.
    OtherJob,
    /// The clock of this computer is before the signing time.
    Clock { now: Timestamp, signed: Timestamp },
}

/// Checks a list against its bundle and returns the signing time.
///
/// The installer takes the check as a value, so that its tests can use
/// invented releases. The program always uses [`check`].
pub type PublisherCheck = fn(list: &[u8], bundle: &[u8]) -> Result<Timestamp, Refusal>;

/// Check that the release workflow signed `list`, and return the signing time.
pub fn check(list: &[u8], bundle: &[u8]) -> Result<Timestamp, Refusal> {
    check_with(
        TRUSTED_ROOT,
        SIGNER_IDENTITY,
        SIGNER_ISSUER,
        Timestamp::now(),
        list,
        bundle,
    )
}

fn check_with(
    trusted_root: &str,
    identity: &str,
    issuer: &str,
    now: Timestamp,
    list: &[u8],
    bundle: &[u8],
) -> Result<Timestamp, Refusal> {
    let bundle = std::str::from_utf8(bundle).map_err(unconfirmed)?;
    let bundle = Bundle::from_json(bundle).map_err(unconfirmed)?;
    if let Some(certificate) = bundle.signing_certificate() {
        let certificate = parse_certificate_info(certificate).map_err(unconfirmed)?;
        // Name the wrong signing job also when the bundle has another fault.
        if certificate
            .identity
            .as_ref()
            .is_some_and(|name| name.as_str() == identity)
            && certificate.issuer.as_deref() == Some(issuer)
        {
            check_claims(&certificate.ci_claims)?;
        }
        // The library compares some signing times with the clock and others not,
        // so a wrong clock would show up as different errors. Compare it once,
        // first, with the earliest time the certificate allows.
        check_clock(now, certificate.not_before)?;
    }
    let trusted_root = TrustedRoot::from_json(trusted_root).map_err(unconfirmed)?;
    let policy = VerificationPolicy::new(IdentityMatcher::Uri(identity.to_owned()), issuer);
    let verified = Verifier::new(&trusted_root)
        .and_then(|verifier| verifier.verify(list, &bundle, &policy))
        .map_err(|error| match error {
            Error::TransparencyLog(TransparencyLogError::IntegratedTimeInFuture { time, now }) => {
                Refusal::Clock { now, signed: time }
            }
            error => unconfirmed(error),
        })?;
    let certificate = verified
        .certificate()
        .ok_or_else(|| unconfirmed("the bundle has no signing certificate"))?;
    // This comparison is the one on verified data, so it must stay. No test turns
    // red without it, because the comparison above refuses the same certificates.
    check_claims(&certificate.ci_claims)?;
    let signed = *verified
        .verified_timestamps()
        .iter()
        .min()
        .ok_or_else(|| unconfirmed("the bundle has no signing time"))?;
    check_clock(now, signed)?;
    Ok(signed)
}

fn unconfirmed(reason: impl fmt::Display) -> Refusal {
    Refusal::Unconfirmed(reason.to_string())
}

fn check_claims(claims: &FulcioCiClaims) -> Result<(), Refusal> {
    let expected = [
        (&claims.source_repository_identifier, Some(REPOSITORY_ID)),
        (
            &claims.source_repository_owner_identifier,
            Some(REPOSITORY_OWNER_ID),
        ),
        (&claims.runner_environment, Some(RUNNER_ENVIRONMENT)),
        (&claims.deployment_environment, DEPLOYMENT_ENVIRONMENT),
    ];
    if expected
        .iter()
        .all(|(claim, expected)| claim.as_deref() == *expected)
    {
        Ok(())
    } else {
        Err(Refusal::OtherJob)
    }
}

fn check_clock(now: Timestamp, signed: Timestamp) -> Result<(), Refusal> {
    if now < signed {
        return Err(Refusal::Clock { now, signed });
    }
    Ok(())
}

/// The age of a release in whole days, when it is old enough for a warning.
fn old_release_days(now: Timestamp, signed: Timestamp) -> Option<i64> {
    let age = now.duration_since(signed);
    (age > SignedDuration::from_hours(24 * OLD_RELEASE_DAYS)).then(|| age.as_hours() / 24)
}

/// The published name of the Sigstore bundle of a release.
pub fn bundle_name(release: &str) -> String {
    format!("registry-stack-{release}-SHA256SUMS.sigstore.json")
}

/// The text for a refused release. The caller must not have changed anything.
///
/// `installer` is the command that installs `release` with its own `rstack`.
/// It is `None` when this program already belongs to that release.
pub fn refusal_text(refusal: &Refusal, release: &str, installer: Option<&str>) -> String {
    let report = format!("{REPOSITORY}/blob/main/SECURITY.md");
    match refusal {
        Refusal::Unconfirmed(reason) => {
            let bundle = bundle_name(release);
            let accepted = match installer {
                Some(installer) => format!(
                    "If cosign accepts, check the files against SHA256SUMS. This rstack is then too old. Run:\n  {installer}"
                ),
                None => format!(
                    "If cosign accepts, this rstack has a fault. Report it: {REPOSITORY}/issues"
                ),
            };
            format!(
                "rstack cannot confirm who published {release}. Nothing was changed.\n\
                 Do not install these files yet. On another computer, check them with the current cosign:\n  \
                 cosign verify-blob SHA256SUMS --bundle {bundle} --certificate-identity {SIGNER_IDENTITY} --certificate-oidc-issuer {SIGNER_ISSUER}\n\
                 If cosign refuses, report it: {report}\n\
                 {accepted}\n\
                 Detail: {reason}"
            )
        }
        Refusal::OtherJob => format!(
            "{release} is signed, but not by the job that signs our releases. Nothing was changed.\n\
             Do not install these files, also not by hand. Report it: {report}"
        ),
        Refusal::Clock { now, signed } => {
            let day = |time: &Timestamp| time.strftime("%Y-%m-%d").to_string();
            let (now, signed) = if day(now) == day(signed) {
                (now.to_string(), signed.to_string())
            } else {
                (day(now), day(signed))
            };
            format!(
                "This server's clock says {now}, but the release says it was signed on {signed}. Nothing was changed.\n\
                 If the clock is wrong, set it and run the command again. If the clock is right, do not use these files."
            )
        }
    }
}

/// The first sentence about an installed release whose saved bundle is refused.
pub fn saved_unconfirmed_text(release: &str) -> String {
    format!("The saved signature of {release} cannot be confirmed.")
}

/// The text for a release whose bundle is absent.
pub fn missing_text(release: &str, asset_dir: Option<&Path>) -> String {
    let bundle = bundle_name(release);
    match asset_dir {
        Some(directory) => format!(
            "The file {bundle} is missing from {}. Nothing was changed.\n\
             Copy it from the release page: {REPOSITORY}/releases/tag/{release}",
            directory.display()
        ),
        None => format!(
            "The file {bundle} is missing from the release page. Nothing was changed.\n\
             Every release has this file, so do not use this one. Report it: {REPOSITORY}/blob/main/SECURITY.md"
        ),
    }
}

/// The warning for a release that is no longer recent, or nothing.
pub fn old_release_text(now: Timestamp, signed: Timestamp) -> Option<String> {
    old_release_days(now, signed).map(|days| {
        format!(
            "This release is {days} days old, if this server's clock is right. Security fixes are only in the newest release. Check the release page: {REPOSITORY}/releases"
        )
    })
}

#[cfg(test)]
mod tests;

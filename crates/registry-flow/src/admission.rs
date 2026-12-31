// SPDX-License-Identifier: Apache-2.0
//! Admission evidence is held in the protected ledger. It never travels
//! through an orchestration input, signal or activity receipt.

use crate::{
    model::{digest, identity},
    Error, Result,
};
use chrono::{DateTime, TimeDelta, Utc};
use registry_platform_oidc::call_context::{VerifiedCallContext, CALL_CONTEXT_CLOCK_LEEWAY_SECS};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Original issuer and subject after token verification. The client ID
/// alone does not establish the subject on whose behalf a call was made.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedCaller {
    pub issuer: String,
    pub subject: String,
}

/// The signed-in person behind a start, as the Document Store knows them: the
/// product token issuer, sign-in provider and subject. Only a verified context
/// establishes this, never the input or the calling service's own token.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedPerson {
    pub issuer: String,
    #[serde(rename = "signInIssuer")]
    pub sign_in_issuer: String,
    pub subject: String,
}

/// What a start proves about the person behind it. A flow that needs nobody
/// starts in every case, and keeps the person only when one is proven.
pub(crate) enum Applicant {
    /// Nobody is named: a machine, a hook, a calendar or a public page.
    Unnamed,
    /// The operator does not let this service name a person.
    NotAllowed { named: bool },
    /// The person acts for somebody else, who may be the one concerned.
    ActingFor,
    /// The call does not establish a consistent pair of issuers.
    External,
    Proven {
        person: VerifiedPerson,
        context: ContextOnce,
    },
}

/// The identity of the context itself. The ledger admits one run for it.
pub(crate) struct ContextOnce {
    pub trust_domain: String,
    pub id: String,
    /// The last moment at which this context can still verify.
    pub expires_at: DateTime<Utc>,
}

impl ContextOnce {
    fn of(context: &VerifiedCallContext) -> Option<Self> {
        Some(Self {
            trust_domain: context.trust_domain.clone(),
            id: context.context_id.clone()?,
            expires_at: DateTime::from_timestamp(context.expires_at, 0)?
                .checked_add_signed(TimeDelta::seconds(CALL_CONTEXT_CLOCK_LEEWAY_SECS))?,
        })
    }
}

impl Applicant {
    /// Judge a context after its signature, times, audience and token binding
    /// were verified. `allowed` is the operator's setting for this service.
    pub(crate) fn judge(allowed: bool, context: Option<&VerifiedCallContext>) -> Result<Self> {
        let named = context.and_then(|c| Some((c, c.person()?)));
        if !allowed {
            return Ok(Self::NotAllowed {
                named: named.is_some(),
            });
        }
        let Some((context, person)) = named else {
            return Ok(Self::Unnamed);
        };
        if context.acting_for.is_some() {
            return Ok(Self::ActingFor);
        }
        let Some(issuer) = &person.product_issuer else {
            return Ok(Self::External);
        };
        if person.sign_in_external != Some(issuer != &person.sign_in_issuer) {
            return Ok(Self::External);
        }
        Ok(Self::Proven {
            person: VerifiedPerson {
                issuer: issuer.clone(),
                sign_in_issuer: person.sign_in_issuer.clone(),
                subject: person.subject.clone(),
            },
            context: ContextOnce::of(context).ok_or(Error::CallContextInvalid)?,
        })
    }

    /// The person, or the reason why a flow that needs one cannot start.
    pub(crate) fn require(&self) -> Result<&VerifiedPerson> {
        match self {
            Self::Proven { person, .. } => Ok(person),
            Self::Unnamed => Err(Error::PersonRequired),
            Self::NotAllowed { .. } => Err(Error::PersonNotAllowed),
            Self::ActingFor => Err(Error::PersonActingFor),
            Self::External => Err(Error::PersonExternal),
        }
    }

    /// Why the run keeps nobody although the context named a person. For the
    /// audit trail of a flow that starts without one.
    pub(crate) fn passed_over(&self) -> Option<&'static str> {
        match self {
            Self::NotAllowed { named: true } => Some("service-may-not-name"),
            Self::ActingFor => Some("acting-for"),
            Self::External => Some("external-sign-in"),
            Self::NotAllowed { named: false } | Self::Unnamed | Self::Proven { .. } => None,
        }
    }
}

/// The person of one call from a page, as Session proved them for this call.
pub(crate) struct PagePerson {
    /// Owns the cases of this person in the ledger, in place of the calling
    /// service. Issuer and subject together name one person.
    pub subject: String,
    pub applicant: Applicant,
    pub start: PageStart,
}

/// What a page call brings to a start besides its person.
pub(crate) struct PageStart {
    /// Only these roles decide whether the person may start a flow.
    pub roles: Vec<String>,
    /// The start uses this context up, also when the run keeps no person.
    pub context: ContextOnce,
}

impl PagePerson {
    /// Judge a context after its signature, times, audience and token binding
    /// were verified. It must say which roles the person holds, even if none.
    pub(crate) fn prove(context: &VerifiedCallContext) -> Result<Self> {
        let person = context.person().ok_or(Error::CallContextInvalid)?;
        let roles = person
            .person_roles
            .clone()
            .ok_or(Error::CallContextInvalid)?;
        if context.acting_for.is_some() {
            return Err(Error::PersonActingFor);
        }
        Ok(Self {
            subject: identity(
                b"flow-page-person-v1",
                &[&person.sign_in_issuer, &person.subject],
            ),
            applicant: Applicant::judge(true, Some(context))?,
            start: PageStart {
                roles,
                context: ContextOnce::of(context).ok_or(Error::CallContextInvalid)?,
            },
        })
    }
}

/// Signed record lineage is independent of the public process projection.
/// A missing value (including a legacy receipt) establishes neither case.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Predecessor {
    #[default]
    Absent,
    FirstSubmission,
    Revision(i64),
}

impl Predecessor {
    fn is_absent(&self) -> bool {
        *self == Self::Absent
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifiedEvent {
    pub source: String,
    pub event_id: String,
    pub event_type: String,
    pub schema: String,
    pub object_type: String,
    pub reference: String,
    pub revision: i64,
    pub digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub submission_version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effect_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Predecessor::is_absent")]
    pub predecessor: Predecessor,
}

/// The provider contract for a document request. Contact resolution
/// requires the issuing service's immutable binding to the caller.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DocumentStart {
    pub application: String,
    pub name: String,
    #[serde(deserialize_with = "opaque")]
    pub recipient: String,
    /// Where the recipient signs in, as the caller that starts the run knows
    /// it. The caller answers for it as it does for the recipient.
    #[serde(
        default,
        deserialize_with = "sign_in_issuer",
        skip_serializing_if = "Option::is_none"
    )]
    pub recipient_sign_in_issuer: Option<String>,
    #[serde(deserialize_with = "opaque")]
    pub contact: String,
}

fn sign_in_issuer<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    let issuer = registry_platform_yaml::Url::deserialize(d)?;
    Ok(Some(issuer.to_string()))
}

fn opaque<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    let value = String::deserialize(d)?;
    if value.len() > 512
        || !value.bytes().any(|b| b.is_ascii_alphabetic())
        || value
            .bytes()
            .any(|b| !b.is_ascii_alphanumeric() && !b"-_:.~/".contains(&b))
        || ["tel:", "mailto:", "sms:", "http:", "https:"]
            .iter()
            .any(|prefix| value.to_ascii_lowercase().starts_with(prefix))
    {
        return Err(serde::de::Error::custom("expected an opaque reference"));
    }
    Ok(value)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "camelCase")]
pub(crate) enum Producer {
    Machine {
        caller: VerifiedCaller,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        person: Option<VerifiedPerson>,
    },
    Hook {
        event: Box<VerifiedEvent>,
    },
}

impl Producer {
    pub(crate) fn protect(
        &self,
        input: &Value,
        target: &mut Value,
        legacy_document_start: bool,
    ) -> Result<()> {
        match self {
            Self::Machine { caller, person } => {
                target["caller"] = serde_json::to_value(caller)?;
                if let Some(person) = person {
                    target["person"] = serde_json::to_value(person)?;
                }
                if legacy_document_start
                    && ["application", "name", "recipient", "contact"]
                        .iter()
                        .all(|k| input.get(k).is_some())
                {
                    let start: DocumentStart = serde_json::from_value(input.clone())?;
                    target["start"] = serde_json::to_value(start)?;
                }
            }
            Self::Hook { event } => target["producer"] = serde_json::to_value(event)?,
        }
        Ok(())
    }
}

/// Everything the edge verified about one start.
pub(crate) struct Evidence {
    pub producer: Option<Producer>,
    pub applicant: Applicant,
    /// Only for a start from a page.
    pub page: Option<PageStart>,
}

impl Evidence {
    /// An embedded caller, which verified its principal itself.
    pub(crate) fn none() -> Self {
        Self {
            producer: None,
            applicant: Applicant::Unnamed,
            page: None,
        }
    }

    pub(crate) fn machine(caller: VerifiedCaller, applicant: Applicant) -> Self {
        let person = applicant.require().ok().cloned();
        Self {
            producer: Some(Producer::Machine { caller, person }),
            applicant,
            page: None,
        }
    }

    pub(crate) fn page(caller: VerifiedCaller, page: PagePerson) -> Self {
        let person = page.applicant.require().ok().cloned();
        Self {
            producer: Some(Producer::Machine { caller, person }),
            applicant: page.applicant,
            page: Some(page.start),
        }
    }

    pub(crate) fn hook(event: VerifiedEvent) -> Self {
        Self {
            producer: Some(Producer::Hook {
                event: Box::new(event),
            }),
            applicant: Applicant::Unnamed,
            page: None,
        }
    }
}

pub(crate) fn protected_digest(input: &Value, producer: Option<&Value>) -> Result<String> {
    match producer {
        Some(origin) => digest(&json!({"input":input,"producer":origin})),
        None => digest(input),
    }
}

pub(crate) fn restore(
    input: &Value,
    producer: Option<Value>,
    expected: &str,
) -> Result<Option<Producer>> {
    if protected_digest(input, producer.as_ref())? != expected {
        return Err(Error::Incompatible);
    }
    producer
        .map(serde_json::from_value)
        .transpose()
        .map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Deployment, InstalledPlan, Plan};

    fn machine_plan(versioned: bool) -> InstalledPlan {
        let project = registry_flow_core::load("../../products/flow/examples/blank").unwrap();
        let mut files = project.sources().clone();
        if versioned {
            files
                .get_mut("flow.yaml")
                .unwrap()
                .extend_from_slice(b"\ncapabilityVersion: 2\n");
        }
        let schema = "contracts/requests/request.schema.json";
        let mut contract: Value = serde_json::from_slice(&files[schema]).unwrap();
        for field in ["application", "name", "recipient", "contact"] {
            contract["properties"][field] = json!({"type":"string","maxLength":80});
        }
        files.insert(schema.to_owned(), serde_json::to_vec(&contract).unwrap());
        let project = registry_flow_core::load_sources(files).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let package = dir.path().join("package");
        let digest = project.build(&package).unwrap();
        let deployment = Deployment {
            institution: "office".into(),
            policy_revision: "approved".into(),
            roles: serde_json::from_value(json!({"intake":{
                "actorKind":"service", "accessProfiles":{"flow":["intake"]}
            }}))
            .unwrap(),
            bindings: Default::default(),
            providers: Default::default(),
            event_sources: Default::default(),
            schedules: Default::default(),
        };
        InstalledPlan::verify(&package, &digest, deployment).unwrap()
    }

    #[test]
    fn only_legacy_machine_admission_interprets_document_fields() {
        let producer = Producer::Machine {
            caller: VerifiedCaller {
                issuer: "https://issuer.example".into(),
                subject: "clerk".into(),
            },
            person: None,
        };
        let mut input = json!({"application":"record","name":"Example","recipient":"office","contact":"front desk"});
        for versioned in [false, true] {
            let plan = machine_plan(versioned);
            plan.validate_admission("request", "intake", &input)
                .unwrap();
            let mut target = json!({});
            let result = producer.protect(&input, &mut target, plan.uses_legacy_document_start());
            if versioned {
                result.unwrap();
                assert_eq!(target["caller"]["subject"], "clerk");
                assert!(target.get("start").is_none());
            } else {
                assert_eq!(result, Err(Error::Invalid));
                let mut valid = input.clone();
                valid["contact"] = json!("directory-entry");
                producer
                    .protect(&valid, &mut target, plan.uses_legacy_document_start())
                    .unwrap();
                assert_eq!(target["start"], valid);
            }
        }
        input["contact"] = json!(false);
        assert_eq!(
            machine_plan(true).validate_admission("request", "intake", &input),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn a_person_is_kept_beside_the_caller_and_never_replaces_it() {
        let caller = || VerifiedCaller {
            issuer: "https://issuer.example".into(),
            subject: "portal".into(),
        };
        let person = VerifiedPerson {
            issuer: "https://issuer.example".into(),
            sign_in_issuer: "https://outside.example".into(),
            subject: "person-1".into(),
        };
        let input = json!({"finding":"clear"});
        let nobody = serde_json::to_value(Producer::Machine {
            caller: caller(),
            person: None,
        })
        .unwrap();
        // A run without a person keeps the bytes it had before one could be named.
        assert_eq!(
            nobody,
            json!({"kind":"machine","caller":{"issuer":"https://issuer.example","subject":"portal"}})
        );
        let named = serde_json::to_value(Producer::Machine {
            caller: caller(),
            person: Some(person),
        })
        .unwrap();
        for (stored, expected) in [
            (nobody, None),
            (
                named,
                Some(
                    json!({"issuer":"https://issuer.example","signInIssuer":"https://outside.example","subject":"person-1"}),
                ),
            ),
        ] {
            let digest = protected_digest(&input, Some(&stored)).unwrap();
            let mut target = json!({});
            restore(&input, Some(stored.clone()), &digest)
                .unwrap()
                .unwrap()
                .protect(&input, &mut target, false)
                .unwrap();
            assert_eq!(target["caller"]["subject"], "portal");
            assert_eq!(target.get("person"), expected.as_ref());
            let mut forged = stored;
            forged["person"] = json!({"issuer":"https://issuer.example","signInIssuer":"https://outside.example","subject":"person-2"});
            assert!(matches!(
                restore(&input, Some(forged), &digest),
                Err(Error::Incompatible)
            ));
        }
    }

    #[test]
    fn restore_preserves_missing_and_verified_lineage_and_checks_the_original_digest() {
        let input = json!({"recordId":"record","revision":4});
        let legacy = json!({"kind":"hook","event":{"source":"source","eventId":"event",
            "eventType":"application_submitted","schema":"urn:test","objectType":"application",
            "reference":"reference","revision":4,"digest":"test"}});
        for (expected, encoded) in [
            (Predecessor::Absent, None),
            (Predecessor::FirstSubmission, Some(json!("firstSubmission"))),
            (Predecessor::Revision(3), Some(json!({"revision":3}))),
        ] {
            let mut stored = legacy.clone();
            if let Some(value) = encoded {
                stored["event"]["predecessor"] = value;
            }
            let digest = protected_digest(&input, Some(&stored)).unwrap();
            let producer = restore(&input, Some(stored.clone()), &digest)
                .unwrap()
                .unwrap();
            let mut target = json!({});
            producer.protect(&input, &mut target, false).unwrap();
            assert_eq!(target["producer"], stored["event"]);
            let event: VerifiedEvent = serde_json::from_value(target["producer"].clone()).unwrap();
            assert_eq!(event.predecessor, expected);
            stored["event"]["predecessor"] = json!({"revision":2});
            assert!(matches!(
                restore(&input, Some(stored), &digest),
                Err(Error::Incompatible)
            ));
        }
    }
}

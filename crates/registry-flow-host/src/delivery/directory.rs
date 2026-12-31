// SPDX-License-Identifier: Apache-2.0
//! Entries are installed capabilities. Re-read the pinned source on every
//! attempt. No contact or secret may be persisted in an effect or echoed.
use super::*;
use registry_documents_client::{ActorKind, GranteeRef};
use registry_flow_core::recovery::{INVALID_ADDRESS, NO_ADDRESS};
use registry_notifications_client::Recipient;
use registry_platform_yaml::Url;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Entry {
    process: LocalId,
    issuer: Option<ExternalId>,
    subject: Option<ExternalId>,
    source: Option<ExternalId>,
    object_type: Option<ExternalId>,
    application: ExternalId,
    selector: LocalId,
    pub recipient: ExternalId,
    /// The issuer of the recipient's access token, as named in `iss`.
    /// Only a step that opens a document asks for it.
    pub recipient_issuer: Option<ExternalId>,
    /// Where the recipient signs in. A store that verifies call contexts gives
    /// no access without it.
    recipient_sign_in_issuer: Option<Url>,
    pub address: Option<Recipient>,
    pub document: Option<uuid::Uuid>,
    pub version: Option<uuid::Uuid>,
}

impl Entry {
    /// The person of this row, who opens the document.
    pub fn reader(&self) -> Result<GranteeRef> {
        Ok(GranteeRef {
            issuer: self.recipient_issuer.clone(),
            sign_in_issuer: self
                .recipient_sign_in_issuer
                .as_ref()
                .map(|issuer| ExternalId::new(issuer.as_str()))
                .transpose()
                .map_err(|_issuer_too_long| Error::Invalid)?,
            subject: self.recipient.clone(),
            kind: ActorKind::Human,
        })
    }

    /// Take a missing sign-in issuer from the active list, when its row is for
    /// the same person and document.
    pub fn completed_by(mut self, active: Result<Self>) -> Result<Self> {
        if self.recipient_sign_in_issuer.is_some() {
            return Ok(self);
        }
        match active {
            Ok(row)
                if row.recipient == self.recipient
                    && row.recipient_issuer == self.recipient_issuer
                    && row.document == self.document
                    && row.version == self.version =>
            {
                self.recipient_sign_in_issuer = row.recipient_sign_in_issuer;
                Ok(self)
            }
            // The active list no longer has this person. The earlier one
            // still decides who gets access.
            Ok(_) | Err(Error::Denied) => Ok(self),
            Err(error) => Err(error),
        }
    }
}

fn rows(value: Value) -> Result<Vec<Entry>> {
    let entries: Vec<Entry> = serde_json::from_value(value)?;
    let mut seen = BTreeSet::new();
    require(!entries.is_empty() && entries.len() <= 4096)?;
    for item in &entries {
        let machine = item.issuer.is_some()
            && item.subject.is_some()
            && item.source.is_none()
            && item.object_type.is_none();
        let event = item.source.is_some()
            && item.object_type.is_some()
            && item.issuer.is_none()
            && item.subject.is_none();
        require(
            (machine || event)
                && item.document.is_some() == item.version.is_some()
                && item
                    .document
                    .iter()
                    .chain(&item.version)
                    .all(|v| !v.is_nil())
                && item.address.as_ref().is_none_or(Recipient::is_well_formed)
                && item.reader().is_ok(),
        )?;
        if !seen.insert((
            &item.process,
            &item.issuer,
            &item.subject,
            &item.source,
            &item.object_type,
            &item.application,
            &item.selector,
        )) {
            return Err(Error::Denied);
        }
    }
    Ok(entries)
}

pub(super) fn select(
    entries: Value,
    process: &str,
    origin: &Value,
    application: &str,
    selector: &str,
) -> Result<Entry> {
    let matches = |expected: &Option<ExternalId>, name: &str| {
        expected.as_ref().map(ExternalId::as_str) == origin[name].as_str()
    };
    rows(entries)?
        .into_iter()
        .find(|row| {
            row.process.as_str() == process
                && row.application.as_str() == application
                && row.selector.as_str() == selector
                && matches(&row.issuer, "issuer")
                && matches(&row.subject, "subject")
                && matches(&row.source, "source")
                && matches(&row.object_type, "objectType")
        })
        .ok_or(Error::Denied)
}

/// A row that one step reads. `person` tells rows apart and is never shown.
pub(crate) struct Listed {
    row: usize,
    person: String,
    named: bool,
}

pub(super) fn listed(entries: Value, process: &str, selector: &str) -> Result<Vec<Listed>> {
    Ok(rows(entries)?
        .into_iter()
        .enumerate()
        .filter(|(_, e)| e.process.as_str() == process && e.selector.as_str() == selector)
        .map(|(i, e)| Listed {
            row: i + 1,
            person: json!([
                e.issuer,
                e.subject,
                e.source,
                e.object_type,
                e.application,
                e.selector,
                e.recipient,
                e.recipient_issuer
            ])
            .to_string(),
            named: e.recipient_sign_in_issuer.is_some(),
        })
        .collect())
}

/// The rows that do not say where a person signs in, by their place in the
/// file. `steps` are all the lists of one process, because the grant and the
/// notice about it can read different ones.
pub(crate) fn unnamed(process: &str, steps: &[(&str, Vec<Listed>)]) -> Vec<Value> {
    let named: BTreeSet<_> = steps
        .iter()
        .flat_map(|(_, rows)| rows)
        .filter(|row| row.named)
        .map(|row| row.person.as_str())
        .collect();
    let mut found = Vec::new();
    for (step, rows) in steps {
        let open = || rows.iter().filter(|row| !row.named);
        if open().next().is_none() {
            continue;
        }
        let places: Vec<_> = open().map(|row| row.row).collect();
        let mut item = json!({"process":process,"step":step,"rows":places});
        let elsewhere: Vec<_> = open()
            .filter(|row| named.contains(row.person.as_str()))
            .map(|row| row.row)
            .collect();
        if !elsewhere.is_empty() {
            item["namedInAnotherList"] = json!(elsewhere);
        }
        found.push(item);
    }
    found
}

impl Config {
    /// The people whom this step gives access, or tells about it.
    pub(crate) fn readers(
        &self,
        resolver: &SecretResolver,
        process: &str,
        selector: &str,
    ) -> Result<Option<Vec<Listed>>> {
        match self {
            Self::Grant {
                directory: Some(directory),
                ..
            }
            | Self::Message {
                directory: Some(directory),
                access: Some(_),
                ..
            } => listed(directory.read(resolver)?, process, selector).map(Some),
            _ => Ok(None),
        }
    }
}

/// The one check of an address: a single email address or an E.164 number.
pub(super) fn address(text: &str) -> Option<Recipient> {
    let recipient = if text.contains('@') {
        Recipient::Email(text.into())
    } else {
        Recipient::Phone(text.into())
    };
    recipient.is_well_formed().then_some(recipient)
}

/// The recipient of a message whose address the run or the step gives, or the
/// reason why there is none. The reason never repeats the address.
pub(super) fn recipient(
    given: Option<&str>,
    channel: Transport,
) -> std::result::Result<Recipient, &'static str> {
    // A person who types or pastes an address often leaves a space at its end.
    let text = given
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .ok_or(NO_ADDRESS)?;
    address(text)
        .filter(|found| carries(channel, found))
        .ok_or(INVALID_ADDRESS)
}

pub(super) fn carries(channel: Transport, recipient: &Recipient) -> bool {
    match recipient {
        Recipient::Email(_) => matches!(channel, Transport::Smtp | Transport::Email),
        Recipient::Phone(_) => matches!(channel, Transport::Sms | Transport::SmsReports),
    }
}

impl Directory {
    /// The address of an office that the operator listed by name.
    pub(super) fn office(
        &self,
        resolver: &SecretResolver,
        name: &str,
        channel: Transport,
    ) -> Result<Recipient> {
        let entries: BTreeMap<LocalId, String> = serde_json::from_value(self.read(resolver)?)?;
        let (_, text) = entries
            .iter()
            .find(|(entry, _)| entry.as_str() == name)
            .ok_or(Error::Denied)?;
        address(text)
            .filter(|found| carries(channel, found))
            .ok_or(Error::Invalid)
    }

    fn read(&self, resolver: &SecretResolver) -> Result<Value> {
        let raw = resolver
            .resolve_binary_reference(&self.entries_ref)
            .map_err(crate::unavailable_reference)?;
        let bytes = raw.expose_secret();
        if bytes.len() > 1_048_576
            || registry_platform_config::sha256_uri(bytes) != self.entries_digest.as_str()
        {
            return Err(Error::Denied);
        }
        registry_platform_canonical_json::parse_json_strict(bytes)
            .map_err(|_may_quote_directory_entry| Error::Invalid)
    }

    pub(super) fn check(
        &self,
        resolver: &SecretResolver,
        process: &str,
        selector: &str,
        channel: Option<Transport>,
        opens: bool,
    ) -> Result<()> {
        let entries = rows(self.read(resolver)?)?;
        let mut matched = false;
        for row in entries
            .iter()
            .filter(|e| e.process.as_str() == process && e.selector.as_str() == selector)
        {
            matched = true;
            if opens && row.recipient_issuer.is_none() {
                return Err(Error::Incompatible);
            }
            if let Some(channel) = channel {
                require(row.address.as_ref().is_some_and(|to| carries(channel, to)))?;
            }
        }
        if !matched {
            return Err(Error::Denied);
        }
        Ok(())
    }

    pub(super) fn resolve(&self, d: &Delivery, r: &Invocation) -> Result<Entry> {
        let origin = match (r.protected.get("caller"), r.protected.get("producer")) {
            (Some(caller), None) => caller,
            (None, Some(event)) => event,
            _ => return Err(Error::Denied),
        };
        let application = text(&r.call["values"], "application")?;
        let find = |list: &Self| {
            select(
                list.read(&d.resolver)?,
                &d.process,
                origin,
                application,
                &d.settings["selector"],
            )
        };
        let row = find(self)?;
        match &self.current {
            Some(active) => row.completed_by(find(active)),
            None => Ok(row),
        }
    }
}

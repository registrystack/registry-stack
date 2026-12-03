// SPDX-License-Identifier: Apache-2.0

//! The message thread on one Proposal: text between its party (the owner or
//! the subject) and the office. The caller's admission decides the side a
//! message is written from; nothing here reads a token. Text leaves this
//! store only in a served document, never in an event, audit entry or log.

use serde_json::{json, Value};
use tokio_postgres::Transaction;
use uuid::Uuid;

use crate::model::ProposalParty;
use crate::mutation::MutationError;

/// The longest message, in UTF-8 bytes: the limit of answers and Casework notes.
pub(crate) const MAX_TEXT_BYTES: usize = 2000;
/// The newest messages a Proposal document carries.
pub(crate) const DOCUMENT_ITEMS: i64 = 20;
/// The most messages one page of the thread carries.
pub(crate) const MAX_PAGE_ITEMS: i64 = 50;

/// The side of the thread a message is written from or read by.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Side {
    Party,
    Official,
}

impl Side {
    /// A party-bound entry writes and reads as the party; any other grant
    /// as the office. The writer does not choose.
    pub(crate) fn of(party: Option<ProposalParty>) -> Self {
        if party.is_some() {
            Self::Party
        } else {
            Self::Official
        }
    }

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Party => "party",
            Self::Official => "official",
        }
    }

    const fn read_position_column(self) -> &'static str {
        match self {
            Self::Party => "party_read_position",
            Self::Official => "official_read_position",
        }
    }
}

/// Text a person can read as written: not empty, within the byte limit, and
/// free of control characters other than line breaks and tabs, of the
/// characters that reorder how text displays, and of characters that do not
/// display at all. A carriage return is kept only before a line feed, as a
/// form post sends a line break.
pub(crate) fn valid_text(text: &str) -> bool {
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        let allowed = match character {
            '\r' => characters.peek() == Some(&'\n'),
            '\n' | '\t' => true,
            _ => !character.is_control() && !hidden_or_reordering(character),
        };
        if !allowed {
            return false;
        }
    }
    !text.trim().is_empty() && text.len() <= MAX_TEXT_BYTES
}

/// Characters that reorder text, take no visible space, or carry hidden
/// tags, so a reader cannot see what was written.
fn hidden_or_reordering(character: char) -> bool {
    matches!(
        character,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Whether the thread has opened: it opens at the first Submit.
pub(crate) async fn opened(
    tx: &Transaction<'_>,
    action_id: &str,
    proposal_id: Uuid,
) -> Result<bool, MutationError> {
    tx.query_one(
        "SELECT EXISTS (SELECT 1 FROM registry_internal.registry_proposal_submissions
          WHERE action_id=$1 AND proposal_id=$2)",
        &[&action_id, &proposal_id],
    )
    .await
    .map(|row| row.get(0))
    .map_err(|_| MutationError::Unavailable)
}

/// The number of messages one side has written. Each side has its own
/// share of the Action's `maximumCount`, so neither can close the thread
/// for the other.
pub(crate) async fn count(
    tx: &Transaction<'_>,
    action_id: &str,
    proposal_id: Uuid,
    side: Side,
) -> Result<i64, MutationError> {
    tx.query_one(
        "SELECT count(*) FROM registry_internal.registry_proposal_messages
          WHERE action_id=$1 AND proposal_id=$2 AND side=$3",
        &[&action_id, &proposal_id, &side.as_str()],
    )
    .await
    .map(|row| row.get(0))
    .map_err(|_| MutationError::Unavailable)
}

/// One message to append. The caller holds the Proposal's state row lock.
pub(crate) struct NewMessage<'a> {
    pub action_id: &'a str,
    pub proposal_id: Uuid,
    pub submission_version: i64,
    pub side: Side,
    pub party_role: Option<ProposalParty>,
    pub sent_by: &'a str,
    pub text: &'a str,
    pub maximum_count: u32,
}

pub(crate) async fn append(
    tx: &Transaction<'_>,
    message: NewMessage<'_>,
) -> Result<Uuid, MutationError> {
    if !valid_text(message.text) {
        return Err(MutationError::InvalidRequestAt(
            crate::problem_location::RequestLocation::proposal_message_text(),
        ));
    }
    if count(tx, message.action_id, message.proposal_id, message.side).await?
        >= i64::from(message.maximum_count)
    {
        return Err(MutationError::ProposalMessageLimitReached);
    }
    let id = Uuid::new_v4();
    let party_role = match (message.side, message.party_role) {
        (Side::Party, Some(ProposalParty::Owner)) => Some("owner"),
        (Side::Party, Some(ProposalParty::Subject)) => Some("subject"),
        (Side::Official, None) => None,
        _ => return Err(MutationError::InvalidRequest),
    };
    tx.execute(
        "INSERT INTO registry_internal.registry_proposal_messages
            (action_id,proposal_id,message_id,position,submission_version,side,party_role,sent_by,text)
         SELECT $1,$2,$3,COALESCE(max(position),0)+1,$4,$5,$6,$7,$8
           FROM registry_internal.registry_proposal_messages
          WHERE action_id=$1 AND proposal_id=$2",
        &[
            &message.action_id,
            &message.proposal_id,
            &id,
            &message.submission_version,
            &message.side.as_str(),
            &party_role,
            &message.sent_by,
            &message.text,
        ],
    )
    .await
    .map_err(|_| MutationError::Unavailable)?;
    Ok(id)
}

/// What one side sees of the thread without its text.
pub(crate) struct Summary {
    pub count: i64,
    pub unread: i64,
    pub last_sent_at: Option<String>,
}

impl Summary {
    pub(crate) fn to_json(&self) -> Value {
        let mut value = json!({"count":self.count,"unread":self.unread});
        if let Some(last) = &self.last_sent_at {
            value["lastSentAt"] = json!(last);
        }
        value
    }
}

/// `unread` counts the other side's messages past the reader's side position.
pub(crate) async fn summary(
    tx: &Transaction<'_>,
    action_id: &str,
    proposal_id: Uuid,
    reader: Side,
) -> Result<Summary, MutationError> {
    let row = tx
        .query_one(
            &format!(
                "SELECT count(m.message_id),
                        count(m.message_id) FILTER (WHERE m.side<>$3 AND m.position>s.{}),
                        to_char(max(m.sent_at) AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
                   FROM registry_internal.registry_proposal_state s
                   LEFT JOIN registry_internal.registry_proposal_messages m
                     ON m.action_id=s.action_id AND m.proposal_id=s.proposal_id
                  WHERE s.action_id=$1 AND s.proposal_id=$2",
                reader.read_position_column()
            ),
            &[&action_id, &proposal_id, &reader.as_str()],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    Ok(Summary {
        count: row.get(0),
        unread: row.get(1),
        last_sent_at: row.get(2),
    })
}

/// The newest messages before `before` (a position), newest first. Each
/// item says whether `reader` wrote it; it never names who did.
pub(crate) async fn page(
    tx: &Transaction<'_>,
    action_id: &str,
    proposal_id: Uuid,
    before: Option<i64>,
    limit: i64,
    reader: &str,
) -> Result<Vec<(i64, Value)>, MutationError> {
    let rows = tx
        .query(
            "SELECT message_id,position,side,party_role,sent_by,text,
                    to_char(sent_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
               FROM registry_internal.registry_proposal_messages
              WHERE action_id=$1 AND proposal_id=$2 AND ($3::bigint IS NULL OR position<$3)
              ORDER BY position DESC LIMIT $4",
            &[&action_id, &proposal_id, &before, &limit],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    Ok(rows
        .iter()
        .map(|row| (row.get(1), message_item(row, reader)))
        .collect())
}

/// Check retained items outside the newest-items window of an admitted thread.
pub(crate) async fn receipt_items_match(
    tx: &Transaction<'_>,
    action_id: &str,
    proposal_id: Uuid,
    items: &[Value],
    reader: &str,
) -> Result<bool, MutationError> {
    let Some(ids) = items
        .iter()
        .map(|item| item.get("id")?.as_str()?.parse::<Uuid>().ok())
        .collect::<Option<Vec<_>>>()
    else {
        return Ok(false);
    };
    let rows = tx
        .query(
            "SELECT message_id,position,side,party_role,sent_by,text,
                    to_char(sent_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
               FROM registry_internal.registry_proposal_messages
              WHERE action_id=$1 AND proposal_id=$2 AND message_id=ANY($3)
              ORDER BY position DESC",
            &[&action_id, &proposal_id, &ids],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    Ok(rows.len() == items.len()
        && rows
            .iter()
            .zip(items)
            .all(|(row, item)| message_item(row, reader) == *item))
}

fn message_item(row: &tokio_postgres::Row, reader: &str) -> Value {
    let mut item = json!({"id":row.get::<_, Uuid>(0),"from":row.get::<_, String>(2),
        "mine":row.get::<_, Option<String>>(4).as_deref()==Some(reader),"sentAt":row.get::<_, String>(6)});
    if let Some(role) = row.get::<_, Option<String>>(3) {
        item["partyRole"] = json!(role);
    }
    // An erased message keeps its place and loses its text.
    if let Some(text) = row.get::<_, Option<String>>(5) {
        item["text"] = json!(text);
    }
    item
}

/// Move `reader`'s side forward through the message `through`. Returns
/// whether the position moved; reading again, or backwards, changes nothing.
/// The caller holds the Proposal's state row lock.
pub(crate) async fn mark_read(
    tx: &Transaction<'_>,
    action_id: &str,
    proposal_id: Uuid,
    reader: Side,
    through: Uuid,
) -> Result<bool, MutationError> {
    let position: i64 = tx
        .query_opt(
            "SELECT position FROM registry_internal.registry_proposal_messages
              WHERE action_id=$1 AND proposal_id=$2 AND message_id=$3",
            &[&action_id, &proposal_id, &through],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?
        .ok_or_else(|| {
            MutationError::InvalidRequestAt(
                crate::problem_location::RequestLocation::proposal_message_through(),
            )
        })?
        .get(0);
    let column = reader.read_position_column();
    let changed = tx
        .execute(
            &format!(
                "UPDATE registry_internal.registry_proposal_state SET {column}=$3
                  WHERE action_id=$1 AND proposal_id=$2 AND {column}<$3"
            ),
            &[&action_id, &proposal_id, &position],
        )
        .await
        .map_err(|_| MutationError::Unavailable)?;
    Ok(changed == 1)
}

/// Correlated with the Proposal row `p`: an office message the party has
/// not read. While the Proposal is open this makes it the party's turn.
pub(crate) const PARTY_UNREAD_SQL: &str = "EXISTS (
    SELECT 1 FROM registry_internal.registry_proposal_messages m
     WHERE m.action_id=p.action_id AND m.proposal_id=p.proposal_id
       AND m.side='official' AND m.position>p.party_read_position)";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_readable_as_written_and_bounded_in_utf8_bytes() {
        assert!(valid_text("Is a scan enough?\nThanks."));
        assert!(valid_text("<b>bold</b> & <script>x</script>"));
        assert!(valid_text(&"\u{e9}".repeat(1000)));
        assert!(!valid_text(&"\u{e9}".repeat(1001)));
        assert!(!valid_text(""));
        assert!(!valid_text(" \n "));
        assert!(!valid_text("Bell \u{0007}"));
        for reordering in ['\u{202E}', '\u{2066}', '\u{200F}', '\u{061C}'] {
            assert!(!valid_text(&format!("Reordered {reordering}text")));
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! How a stored row's secret part is sealed.
//!
//! A row of `sessions` or `pending_sign_ins` keeps its secret part sealed:
//! XChaCha20-Poly1305 under a versioned key, a fresh random nonce per write,
//! and associated data that binds the table, the row key, the key version and
//! the layout version. A sealed value copied onto another row, another table,
//! another key version or another layout does not open. The nonce and the
//! ciphertext are stored in separate columns beside the key version.
//!
//! Writes seal with the current key only. A read opens with the key whose
//! version the row names, the current one or the optional previous one, and
//! with no other.
//!
//! Each sealing key also derives one 32-byte person-digest subkey on
//! construction (HKDF-Expand with SHA-256 and label
//! `registry-session person-digest v1`, independent of `LAYOUT_VERSION`) to
//! compute the keyed `person_digest` over length-prefixed raw UTF-8 issuer and
//! subject bytes. Nothing here carries a key, a nonce, a plaintext, a
//! ciphertext, an issuer, a subject or a digest into an error or a `Debug`
//! output.

use registry_platform_crypto::{mac, xchacha_seal};
use zeroize::Zeroizing;

/// The length of the nonce stored beside every sealed value.
pub(crate) const NONCE_BYTES: usize = xchacha_seal::NONCE_BYTES;

/// The length of a stored person digest.
pub(crate) const PERSON_DIGEST_BYTES: usize = mac::HMAC_SHA256_TAG_BYTES;

/// Labels the layout of the sealed payloads, so a later layout can be told
/// apart from this one. A row sealed under layout 1, which held no deadline
/// and no earlier review bearers, does not open: migration 2 removes them.
const LAYOUT_VERSION: u32 = 2;

/// Names the purpose of the associated data, so it cannot be confused with
/// another product's.
const AAD_DOMAIN: &[u8] = b"registry-session store-seal";

/// HKDF-Expand info for the per-key person digest subkey. Carries its own
/// version and stays independent of `LAYOUT_VERSION`.
const PERSON_DIGEST_LABEL: &[u8] = b"registry-session person-digest v1";

/// The table a sealed value belongs to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Table {
    Sessions,
    PendingSignIns,
}

impl Table {
    const fn label(self) -> &'static [u8] {
        match self {
            Self::Sessions => b"sessions",
            Self::PendingSignIns => b"pending_sign_ins",
        }
    }
}

/// One sealing key and its version. The key and its derived person-digest key
/// are wiped when dropped.
pub(crate) struct SealingKey {
    version: u32,
    secret: Zeroizing<[u8; 32]>,
    person_digest_key: Zeroizing<[u8; PERSON_DIGEST_BYTES]>,
}

impl SealingKey {
    pub(crate) fn new(version: u32, secret: Zeroizing<[u8; 32]>) -> Self {
        let person_digest_key = derive_person_digest_key(&secret);
        Self {
            version,
            secret,
            person_digest_key,
        }
    }

    fn person_digest(&self, message: &[u8]) -> [u8; PERSON_DIGEST_BYTES] {
        mac::hmac_sha256(self.person_digest_key.as_slice(), message)
    }
}

/// Derives the 32-byte person digest subkey as one block of HKDF-Expand with
/// SHA-256: `HMAC-SHA-256(sealing key, label || 0x01)`.
fn derive_person_digest_key(secret: &[u8; 32]) -> Zeroizing<[u8; PERSON_DIGEST_BYTES]> {
    let mut input = [0u8; PERSON_DIGEST_LABEL.len() + 1];
    input[..PERSON_DIGEST_LABEL.len()].copy_from_slice(PERSON_DIGEST_LABEL);
    input[PERSON_DIGEST_LABEL.len()] = 0x01;
    Zeroizing::new(mac::hmac_sha256(secret, &input))
}

impl std::fmt::Debug for SealingKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SealingKey")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// The current key and the optional previous one.
#[derive(Debug)]
pub(crate) struct SealingKeys {
    current: SealingKey,
    previous: Option<SealingKey>,
}

/// Why two keys cannot be used together.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SealingKeysError {
    /// The current and the previous key name the same version.
    SameVersion,
}

/// A person's keyed digest under the current sealing key, and under the
/// optional previous key during a rotation. The current digest is always first
/// so inserts and rewrites use it directly, while the per-person limit matches
/// both.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct PersonDigests {
    pub(crate) current: [u8; PERSON_DIGEST_BYTES],
    pub(crate) previous: Option<[u8; PERSON_DIGEST_BYTES]>,
}

/// Why a person digest was not computed. Carries nothing else.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PersonDigestError {
    /// The issuer or the subject is longer than its four-byte length prefix.
    InputTooLong,
}

impl SealingKeys {
    pub(crate) fn new(
        current: SealingKey,
        previous: Option<SealingKey>,
    ) -> Result<Self, SealingKeysError> {
        if previous
            .as_ref()
            .is_some_and(|previous| previous.version == current.version)
        {
            return Err(SealingKeysError::SameVersion);
        }
        Ok(Self { current, previous })
    }

    /// The key of exactly `version`, if one is configured.
    fn named(&self, version: u32) -> Option<&SealingKey> {
        std::iter::once(&self.current)
            .chain(self.previous.as_ref())
            .find(|key| key.version == version)
    }

    /// Whether a configured sealing key names `version`.
    pub(crate) fn names_version(&self, version: u32) -> bool {
        self.named(version).is_some()
    }

    /// Computes the person digest under the current key and, when configured,
    /// under the previous key, sharing one zeroizing message buffer for the
    /// pair.
    pub(crate) fn person_digests(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<PersonDigests, PersonDigestError> {
        let message = person_digest_message(issuer, subject)?;
        Ok(PersonDigests {
            current: self.current.person_digest(&message),
            previous: self
                .previous
                .as_ref()
                .map(|key| key.person_digest(&message)),
        })
    }
}

fn checked_message_layout(
    issuer_len: usize,
    subject_len: usize,
) -> Result<(u32, u32, usize), PersonDigestError> {
    let issuer = u32::try_from(issuer_len).map_err(|_| PersonDigestError::InputTooLong)?;
    let subject = u32::try_from(subject_len).map_err(|_| PersonDigestError::InputTooLong)?;
    let total = 8usize
        .checked_add(issuer_len)
        .and_then(|len| len.checked_add(subject_len))
        .ok_or(PersonDigestError::InputTooLong)?;
    Ok((issuer, subject, total))
}

/// Encodes `(issuer, subject)` as big-endian `u32` byte lengths followed by
/// their raw UTF-8 bytes, without trimming, case folding or normalisation.
fn person_digest_message(
    issuer: &str,
    subject: &str,
) -> Result<Zeroizing<Vec<u8>>, PersonDigestError> {
    let (issuer_len, subject_len, total) = checked_message_layout(issuer.len(), subject.len())?;
    let mut message = Zeroizing::new(Vec::with_capacity(total));
    message.extend_from_slice(&issuer_len.to_be_bytes());
    message.extend_from_slice(issuer.as_bytes());
    message.extend_from_slice(&subject_len.to_be_bytes());
    message.extend_from_slice(subject.as_bytes());
    Ok(message)
}

/// A row's sealed part as it is stored: the `key_version`, `nonce` and
/// `sealed` columns.
pub(crate) struct Sealed {
    pub(crate) key_version: u32,
    pub(crate) nonce: Vec<u8>,
    pub(crate) sealed: Vec<u8>,
}

/// Why a value was not sealed or opened. Carries nothing else.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SealError {
    /// No configured key has the version the row names.
    UnknownKeyVersion,
    /// The stored value is malformed, or does not authenticate for this
    /// table, row key, key version and layout.
    DoesNotOpen,
    /// The value could not be sealed: the random number generator or the
    /// cipher failed.
    Unavailable,
}

/// The associated data. Every variable-length field is length-prefixed, so
/// no two bindings produce the same bytes.
fn associated_data(table: Table, row_key: &[u8; 32], key_version: u32, layout: u32) -> Vec<u8> {
    let label = table.label();
    let mut aad = Vec::with_capacity(AAD_DOMAIN.len() + 1 + label.len() + 32 + 4 + 4);
    aad.extend_from_slice(AAD_DOMAIN);
    // Each label is far shorter than 256 bytes.
    aad.push(label.len() as u8);
    aad.extend_from_slice(label);
    aad.extend_from_slice(row_key);
    aad.extend_from_slice(&key_version.to_be_bytes());
    aad.extend_from_slice(&layout.to_be_bytes());
    aad
}

/// Seal `plaintext` for the row `row_key` of `table` under the current key.
pub(crate) fn seal(
    keys: &SealingKeys,
    table: Table,
    row_key: &[u8; 32],
    plaintext: &[u8],
) -> Result<Sealed, SealError> {
    let key = &keys.current;
    let aad = associated_data(table, row_key, key.version, LAYOUT_VERSION);
    let mut joined =
        xchacha_seal::seal(&key.secret, &aad, plaintext).map_err(|_| SealError::Unavailable)?;
    let sealed = joined.split_off(NONCE_BYTES);
    Ok(Sealed {
        key_version: key.version,
        nonce: joined,
        sealed,
    })
}

/// Open the sealed part of the row `row_key` of `table`, with the key whose
/// version the row names.
pub(crate) fn open(
    keys: &SealingKeys,
    table: Table,
    row_key: &[u8; 32],
    sealed: &Sealed,
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let key = keys
        .named(sealed.key_version)
        .ok_or(SealError::UnknownKeyVersion)?;
    if sealed.nonce.len() != NONCE_BYTES {
        return Err(SealError::DoesNotOpen);
    }
    let aad = associated_data(table, row_key, key.version, LAYOUT_VERSION);
    let mut joined = Vec::with_capacity(NONCE_BYTES + sealed.sealed.len());
    joined.extend_from_slice(&sealed.nonce);
    joined.extend_from_slice(&sealed.sealed);
    xchacha_seal::open(&key.secret, &aad, &joined).map_err(|_| SealError::DoesNotOpen)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROW: [u8; 32] = [0x11; 32];
    const OTHER_ROW: [u8; 32] = [0x22; 32];

    fn key(version: u32, byte: u8) -> SealingKey {
        SealingKey::new(version, Zeroizing::new([byte; 32]))
    }

    fn keys(current: (u32, u8), previous: Option<(u32, u8)>) -> SealingKeys {
        SealingKeys::new(
            key(current.0, current.1),
            previous.map(|(version, byte)| key(version, byte)),
        )
        .expect("distinct versions")
    }

    fn plaintext() -> Zeroizing<Vec<u8>> {
        Zeroizing::new(b"synthetic session payload".to_vec())
    }

    fn seal_one(keys: &SealingKeys, table: Table, row_key: &[u8; 32]) -> Sealed {
        seal(keys, table, row_key, &plaintext()).expect("seals")
    }

    #[test]
    fn a_sealed_value_opens_on_its_own_row() {
        let keys = keys((1, 7), None);
        for table in [Table::Sessions, Table::PendingSignIns] {
            let sealed = seal_one(&keys, table, &ROW);
            assert_eq!(sealed.key_version, 1);
            assert_eq!(sealed.nonce.len(), NONCE_BYTES);
            assert_eq!(
                sealed.sealed.len(),
                plaintext().len() + xchacha_seal::TAG_BYTES
            );
            assert_eq!(
                open(&keys, table, &ROW, &sealed).expect("opens").as_slice(),
                plaintext().as_slice()
            );
        }
    }

    #[test]
    fn each_write_draws_a_fresh_nonce() {
        let keys = keys((1, 7), None);
        let first = seal_one(&keys, Table::Sessions, &ROW);
        let second = seal_one(&keys, Table::Sessions, &ROW);
        assert_ne!(first.nonce, second.nonce);
        assert_ne!(first.sealed, second.sealed);
    }

    #[test]
    fn a_sealed_value_copied_to_another_row_or_table_does_not_open() {
        let keys = keys((1, 7), None);
        let sealed = seal_one(&keys, Table::Sessions, &ROW);
        assert_eq!(
            open(&keys, Table::Sessions, &OTHER_ROW, &sealed).err(),
            Some(SealError::DoesNotOpen)
        );
        assert_eq!(
            open(&keys, Table::PendingSignIns, &ROW, &sealed).err(),
            Some(SealError::DoesNotOpen)
        );
        assert_eq!(
            open(&keys, Table::PendingSignIns, &OTHER_ROW, &sealed).err(),
            Some(SealError::DoesNotOpen)
        );
    }

    #[test]
    fn a_substituted_key_version_does_not_open_even_when_the_key_bytes_match() {
        let keys = keys((2, 7), Some((1, 7)));
        let mut sealed = seal_one(&keys, Table::Sessions, &ROW);
        assert_eq!(sealed.key_version, 2);
        sealed.key_version = 1;
        assert_eq!(
            open(&keys, Table::Sessions, &ROW, &sealed).err(),
            Some(SealError::DoesNotOpen)
        );
    }

    #[test]
    fn a_value_sealed_under_another_layout_does_not_open() {
        let keys = keys((1, 7), None);
        for layout in [LAYOUT_VERSION - 1, LAYOUT_VERSION + 1] {
            let aad = associated_data(Table::Sessions, &ROW, 1, layout);
            let mut joined = xchacha_seal::seal(&keys.current.secret, &aad, &plaintext())
                .expect("seals under another layout");
            let ciphertext = joined.split_off(NONCE_BYTES);
            let sealed = Sealed {
                key_version: 1,
                nonce: joined,
                sealed: ciphertext,
            };
            assert_eq!(
                open(&keys, Table::Sessions, &ROW, &sealed).err(),
                Some(SealError::DoesNotOpen),
                "layout {layout}"
            );
        }
    }

    #[test]
    fn the_associated_data_binds_each_field_unambiguously() {
        let base = associated_data(Table::Sessions, &ROW, 1, 1);
        let variants = [
            associated_data(Table::PendingSignIns, &ROW, 1, 1),
            associated_data(Table::Sessions, &OTHER_ROW, 1, 1),
            associated_data(Table::Sessions, &ROW, 2, 1),
            associated_data(Table::Sessions, &ROW, 1, 2),
        ];
        for variant in &variants {
            assert_ne!(&base, variant);
        }
        // The key version and the layout swapped must not collide.
        assert_ne!(
            associated_data(Table::Sessions, &ROW, 1, 2),
            associated_data(Table::Sessions, &ROW, 2, 1)
        );
        assert!(base.starts_with(AAD_DOMAIN));
    }

    #[test]
    fn writes_seal_with_the_current_key_only() {
        let keys = keys((2, 9), Some((1, 7)));
        let sealed = seal_one(&keys, Table::Sessions, &ROW);
        assert_eq!(sealed.key_version, 2);
        let current_only = self::keys((2, 9), None);
        assert_eq!(
            open(&current_only, Table::Sessions, &ROW, &sealed)
                .expect("opens with the current key alone")
                .as_slice(),
            plaintext().as_slice()
        );
    }

    #[test]
    fn rotation_opens_both_versions_until_the_previous_key_is_removed() {
        let before = keys((1, 7), None);
        let old = seal_one(&before, Table::PendingSignIns, &ROW);

        let rotated = keys((2, 9), Some((1, 7)));
        assert_eq!(
            open(&rotated, Table::PendingSignIns, &ROW, &old)
                .expect("the previous key still opens")
                .as_slice(),
            plaintext().as_slice()
        );
        let fresh = seal_one(&rotated, Table::PendingSignIns, &ROW);
        assert_eq!(fresh.key_version, 2);

        let after = keys((2, 9), None);
        assert_eq!(
            open(&after, Table::PendingSignIns, &ROW, &old).err(),
            Some(SealError::UnknownKeyVersion)
        );
        assert_eq!(
            open(&after, Table::PendingSignIns, &ROW, &fresh)
                .expect("the current key opens")
                .as_slice(),
            plaintext().as_slice()
        );
        assert_eq!(
            open(&before, Table::PendingSignIns, &ROW, &fresh).err(),
            Some(SealError::UnknownKeyVersion)
        );
    }

    #[test]
    fn a_version_opens_only_with_the_key_of_that_version() {
        // The row names version 1 but the key configured as version 1 is not
        // the one it was sealed under.
        let sealed = seal_one(&keys((1, 7), None), Table::Sessions, &ROW);
        let replaced = keys((2, 7), Some((1, 8)));
        assert_eq!(
            open(&replaced, Table::Sessions, &ROW, &sealed).err(),
            Some(SealError::DoesNotOpen)
        );
    }

    #[test]
    fn the_current_and_previous_keys_must_name_distinct_versions() {
        assert_eq!(
            SealingKeys::new(key(3, 7), Some(key(3, 9))).err(),
            Some(SealingKeysError::SameVersion)
        );
    }

    #[test]
    fn a_tampered_nonce_or_ciphertext_does_not_open() {
        let keys = keys((1, 7), None);
        let sealed = seal_one(&keys, Table::Sessions, &ROW);
        for index in [0, NONCE_BYTES - 1] {
            let mut nonce = sealed.nonce.clone();
            nonce[index] ^= 1;
            let altered = Sealed {
                key_version: 1,
                nonce,
                sealed: sealed.sealed.clone(),
            };
            assert_eq!(
                open(&keys, Table::Sessions, &ROW, &altered).err(),
                Some(SealError::DoesNotOpen),
                "nonce byte {index}"
            );
        }
        for index in [0, sealed.sealed.len() - 1] {
            let mut ciphertext = sealed.sealed.clone();
            ciphertext[index] ^= 1;
            let altered = Sealed {
                key_version: 1,
                nonce: sealed.nonce.clone(),
                sealed: ciphertext,
            };
            assert_eq!(
                open(&keys, Table::Sessions, &ROW, &altered).err(),
                Some(SealError::DoesNotOpen),
                "ciphertext byte {index}"
            );
        }
    }

    #[test]
    fn a_malformed_nonce_or_ciphertext_does_not_open() {
        let keys = keys((1, 7), None);
        let sealed = seal_one(&keys, Table::Sessions, &ROW);
        let mut joined = sealed.nonce.clone();
        joined.extend_from_slice(&sealed.sealed);
        // The joined bytes would open; only the column split moved.
        let shifted = [
            (NONCE_BYTES - 1, "a short nonce"),
            (NONCE_BYTES + 1, "a long nonce"),
            (0, "an empty nonce"),
        ];
        for (split, case) in shifted {
            let altered = Sealed {
                key_version: 1,
                nonce: joined[..split].to_vec(),
                sealed: joined[split..].to_vec(),
            };
            assert_eq!(
                open(&keys, Table::Sessions, &ROW, &altered).err(),
                Some(SealError::DoesNotOpen),
                "{case}"
            );
        }
        for length in [0, 1, xchacha_seal::TAG_BYTES - 1] {
            let altered = Sealed {
                key_version: 1,
                nonce: sealed.nonce.clone(),
                sealed: sealed.sealed[..length].to_vec(),
            };
            assert_eq!(
                open(&keys, Table::Sessions, &ROW, &altered).err(),
                Some(SealError::DoesNotOpen),
                "ciphertext of {length} bytes"
            );
        }
    }

    #[test]
    fn debug_output_names_no_key_bytes() {
        let keys = keys((4, 0xAB), Some((3, 0xCD)));
        let shown = format!("{keys:?}");
        assert!(shown.contains("version: 4"), "{shown}");
        assert!(shown.contains("version: 3"), "{shown}");
        for byte in ["171", "205", "0xab", "0xcd", "AB", "CD", "secret"] {
            assert!(!shown.contains(byte), "{byte} in {shown}");
        }
        assert!(
            shown
                == "SealingKeys { current: SealingKey { version: 4, .. }, previous: Some(SealingKey { version: 3, .. }) }",
            "SealingKeys debug output included unexpected fields or bytes"
        );
    }

    #[test]
    fn errors_carry_no_value() {
        assert_eq!(format!("{:?}", SealError::DoesNotOpen), "DoesNotOpen");
        assert_eq!(
            format!("{:?}", SealError::UnknownKeyVersion),
            "UnknownKeyVersion"
        );
        assert_eq!(format!("{:?}", SealError::Unavailable), "Unavailable");
        assert_eq!(
            format!("{:?}", PersonDigestError::InputTooLong),
            "InputTooLong"
        );
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        assert!(
            hex.len().is_multiple_of(2),
            "hex fixture must have even length"
        );
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex fixture"))
            .collect()
    }

    #[test]
    fn the_person_digest_matches_its_known_answer() {
        fn is_zeroizing_bytes(_: &Zeroizing<Vec<u8>>) {}
        fn is_zeroizing_key(_: &Zeroizing<[u8; PERSON_DIGEST_BYTES]>) {}

        let secret = Zeroizing::new(std::array::from_fn(|index| index as u8));
        let sealing_key = SealingKey::new(1, secret);
        is_zeroizing_key(&sealing_key.person_digest_key);

        let expected_digest_key =
            decode_hex("5d4f67e877b440e5a10dc609280d8913fc9216504d4884c8cbedc9dc70e208f5");
        assert!(
            sealing_key.person_digest_key.as_slice() == expected_digest_key.as_slice(),
            "derived person digest key did not match the known answer"
        );

        let issuer = "https://issuer.example";
        let subject = "person-1";
        let message = person_digest_message(issuer, subject).expect("encodes person message");
        is_zeroizing_bytes(&message);

        let expected_message = decode_hex(
            "0000001668747470733a2f2f6973737565722e6578616d706c6500000008706572736f6e2d31",
        );
        assert!(
            message.as_slice() == expected_message.as_slice(),
            "person digest message did not match the known answer"
        );

        let keys = SealingKeys::new(sealing_key, None).expect("single key");
        let digests = keys
            .person_digests(issuer, subject)
            .expect("computes person digest");
        assert_eq!(digests.current.len(), PERSON_DIGEST_BYTES);
        let expected_digest =
            decode_hex("4e48a1d7fe02d39d35ea62b108e3fdad6fe3bf55a164df2674cc9f765b2a1aa8");
        assert!(
            digests.current.as_slice() == expected_digest.as_slice(),
            "person digest did not match the known answer"
        );
        assert!(
            digests.previous.is_none(),
            "single key must not produce a previous digest"
        );
    }

    #[test]
    fn person_digest_distinguishes_splits_and_does_not_normalise() {
        let keys = keys((1, 7), None);
        let base = keys
            .person_digests("https://issuer.example", "person-1")
            .expect("base digest")
            .current;
        for (issuer, subject, case) in [
            (
                "https://issuer.exampl",
                "eperson-1",
                "byte moved to subject",
            ),
            ("https://issuer.examplep", "erson-1", "byte moved to issuer"),
            (
                "https://issuer.example ",
                "person-1",
                "trailing space on issuer",
            ),
            (
                "https://issuer.example",
                "person-1 ",
                "trailing space on subject",
            ),
            ("HTTPS://ISSUER.EXAMPLE", "person-1", "case folded issuer"),
        ] {
            let other = keys
                .person_digests(issuer, subject)
                .expect("other digest")
                .current;
            assert!(other != base, "digest collided for {case}");
        }
        let nfc = keys
            .person_digests("https://issuer.example", "\u{00e9}")
            .expect("nfc digest")
            .current;
        let nfd = keys
            .person_digests("https://issuer.example", "e\u{0301}")
            .expect("nfd digest")
            .current;
        assert!(nfc != nfd, "digest must not normalise Unicode forms");
    }

    #[test]
    fn person_digest_message_uses_checked_utf8_byte_lengths() {
        let issuer = "https://\u{00e9}.example";
        let subject = "\u{20ac}-1";
        assert_eq!(issuer.len(), 18);
        assert_eq!(subject.len(), 5);

        let message = person_digest_message(issuer, subject).expect("encodes utf-8 lengths");
        let mut expected = Vec::with_capacity(4 + 18 + 4 + 5);
        expected.extend_from_slice(&18u32.to_be_bytes());
        expected.extend_from_slice(issuer.as_bytes());
        expected.extend_from_slice(&5u32.to_be_bytes());
        expected.extend_from_slice(subject.as_bytes());
        assert!(
            message.as_slice() == expected.as_slice(),
            "message did not prefix UTF-8 byte lengths"
        );

        assert_eq!(
            checked_message_layout(usize::MAX, 0),
            Err(PersonDigestError::InputTooLong)
        );
        assert_eq!(
            checked_message_layout(0, usize::MAX),
            Err(PersonDigestError::InputTooLong)
        );
        if let Some(over_u32) = usize::try_from(u32::MAX)
            .ok()
            .and_then(|max| max.checked_add(1))
        {
            assert_eq!(
                checked_message_layout(over_u32, 1),
                Err(PersonDigestError::InputTooLong)
            );
            assert_eq!(
                checked_message_layout(1, over_u32),
                Err(PersonDigestError::InputTooLong)
            );
        }
    }

    #[test]
    fn person_digests_track_current_and_previous_across_rotation() {
        let issuer = "https://issuer.example";
        let subject = "person-1";

        let before = keys((1, 7), None)
            .person_digests(issuer, subject)
            .expect("before rotation");
        assert!(
            before.previous.is_none(),
            "before rotation must have no previous digest"
        );

        let rotated = keys((2, 9), Some((1, 7)))
            .person_digests(issuer, subject)
            .expect("during rotation");
        assert!(
            rotated.current != before.current,
            "current digest must change under a new key"
        );
        assert!(
            rotated.previous == Some(before.current),
            "previous digest must match the prior key's digest"
        );

        let after = keys((2, 9), None)
            .person_digests(issuer, subject)
            .expect("after rotation");
        assert!(
            after.current == rotated.current,
            "current digest must stay stable when previous is removed"
        );
        assert!(
            after.previous.is_none(),
            "after rotation must have no previous digest"
        );
    }

    #[test]
    fn names_version_matches_current_and_previous_only() {
        let single = keys((2, 9), None);
        assert!(single.names_version(2));
        assert!(!single.names_version(1));
        assert!(!single.names_version(0));
        assert!(!single.names_version(u32::MAX));

        let rotated = keys((2, 9), Some((1, 7)));
        assert!(rotated.names_version(2));
        assert!(rotated.names_version(1));
        assert!(!rotated.names_version(0));
        assert!(!rotated.names_version(3));

        let bounds = keys((u32::MAX, 9), Some((0, 7)));
        assert!(bounds.names_version(0));
        assert!(bounds.names_version(u32::MAX));
        assert!(!bounds.names_version(1));
    }
}

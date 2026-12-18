// SPDX-License-Identifier: Apache-2.0
//! Product-owned key custody and contextual encryption over Platform Crypto.

use crate::{CoordinatorError, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use registry_platform_crypto::{
    mac::hmac_sha256,
    sealed_value::{self, Context},
};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    sync::{Arc, OnceLock},
};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct StateKeys {
    active: u32,
    active_version: Arc<str>,
    keys: Arc<BTreeMap<u32, Zeroizing<[u8; 32]>>>,
    admission: Arc<Zeroizing<[u8; 32]>>,
    cached_custody: Arc<OnceLock<(String, serde_json::Map<String, Value>)>>,
}

fn invalid() -> CoordinatorError {
    CoordinatorError::new(
        "protected-state-unavailable",
        "protected state could not be authenticated with the configured keys",
    )
}

/// Configured state key versions a database's custody does not hold.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct UnregisteredVersions {
    /// Versions the database does not register, which apply would register.
    pub absent: Vec<u32>,
    /// Versions the database registers with other key bytes or under another
    /// database identity, which apply refuses.
    pub conflicting: Vec<u32>,
}

impl UnregisteredVersions {
    pub(crate) fn is_empty(&self) -> bool {
        self.absent.is_empty() && self.conflicting.is_empty()
    }
}

impl StateKeys {
    /// Payload keys rotate independently of the stable admission commitment key.
    /// Keep retained read keys and the admission key with the backup's key custody.
    pub fn new(
        active: u32,
        keys: BTreeMap<u32, [u8; 32]>,
        admission_key: [u8; 32],
    ) -> Result<Self> {
        if active == 0
            || keys.len() > 16
            || keys.is_empty()
            || keys.contains_key(&0)
            || !keys.contains_key(&active)
            || keys.values().any(|key| key == &[0; 32])
            || admission_key == [0; 32]
        {
            return Err(CoordinatorError::new("state-keys-invalid", "configure one active nonzero key version, retained read keys and a separate stable admission key"));
        }
        if keys.values().any(|key| key == &admission_key) {
            return Err(CoordinatorError::new(
                "state-keys-invalid",
                "use separate payload encryption and admission commitment keys",
            ));
        }
        Ok(Self {
            active,
            active_version: Arc::from(active.to_string()),
            keys: Arc::new(
                keys.into_iter()
                    .map(|(v, k)| (v, Zeroizing::new(k)))
                    .collect(),
            ),
            admission: Arc::new(Zeroizing::new(admission_key)),
            cached_custody: Arc::new(OnceLock::new()),
        })
    }

    fn compute_custody_markers(&self, database: &str) -> serde_json::Map<String, Value> {
        self.keys
            .iter()
            .map(|(version, key)| {
                let mut input = b"registry-coordinator/payload-key-custody/v1".to_vec();
                input.extend_from_slice(&(database.len() as u64).to_be_bytes());
                input.extend_from_slice(database.as_bytes());
                input.extend_from_slice(&version.to_be_bytes());
                (
                    version.to_string(),
                    Value::String(hex::encode(hmac_sha256(key.as_ref(), &input))),
                )
            })
            .collect()
    }

    fn custody_markers_map(&self, database: &str) -> Cow<'_, serde_json::Map<String, Value>> {
        let (cached_database, cached_markers) = self
            .cached_custody
            .get_or_init(|| (database.to_owned(), self.compute_custody_markers(database)));
        if cached_database == database {
            Cow::Borrowed(cached_markers)
        } else {
            Cow::Owned(self.compute_custody_markers(database))
        }
    }

    pub(crate) fn custody_markers(&self, database: &str) -> Value {
        Value::Object(self.custody_markers_map(database).into_owned())
    }
    pub(crate) fn verify_custody(
        &self,
        database: &str,
        registered: &Value,
        allow_new: bool,
    ) -> Result<()> {
        let registered = registered
            .as_object()
            .filter(|v| !v.is_empty() && v.len() <= 16)
            .ok_or_else(invalid)?;
        let configured = self.custody_markers_map(database);
        for (version, marker) in registered {
            if configured.get(version) != Some(marker) {
                return Err(CoordinatorError::new(
                    "state-key-custody",
                    "the runtime file omits a registered payload state key version or names different key bytes for it",
                )
                .suggest("list every registered version in deployment.stateKeys with its original key file; recover a missing key from deployment custody"));
            }
        }
        if !allow_new
            && registered.get(&*self.active_version) != configured.get(&*self.active_version)
        {
            return Err(CoordinatorError::new(
                "state-key-custody",
                "deployment.activeStateKey names a version apply has not registered",
            )
            .suggest("run coordinatorctl apply with this runtime file to register the version, then start the service"));
        }
        Ok(())
    }
    /// Configured payload state key versions whose custody marker `registered`
    /// does not hold. `None` when `registered` is not a commitment map, so a
    /// caller cannot read it as nothing to register.
    pub(crate) fn unregistered_versions(
        &self,
        database: &str,
        registered: &Value,
    ) -> Option<UnregisteredVersions> {
        let registered = registered.as_object()?;
        let configured = self.custody_markers_map(database);
        let mut versions = UnregisteredVersions::default();
        for version in self.keys.keys().copied() {
            let key = version.to_string();
            match registered.get(&key) {
                None => versions.absent.push(version),
                Some(marker) if Some(marker) != configured.get(&key) => {
                    versions.conflicting.push(version)
                }
                Some(_) => {}
            }
        }
        Some(versions)
    }

    pub(crate) fn commitment(&self, purpose: &str, parts: &[&[u8]]) -> String {
        let mut bytes = b"registry-coordinator/commitment/v1".to_vec();
        for part in std::iter::once(purpose.as_bytes()).chain(parts.iter().copied()) {
            bytes.extend_from_slice(&(part.len() as u64).to_be_bytes());
            bytes.extend_from_slice(part);
        }
        hex::encode(hmac_sha256(self.admission.as_ref().as_ref(), &bytes))
    }

    pub(crate) fn seal<T: Serialize>(
        &self,
        database: &str,
        run: &str,
        purpose: &str,
        step: &str,
        value: &T,
    ) -> Result<Value> {
        let bytes = Zeroizing::new(serde_json::to_vec(value).map_err(|_| invalid())?);
        let envelope = sealed_value::seal(
            &self.keys[&self.active],
            &Context {
                domain: "registry-coordinator/state/v1",
                scope: &[database, run, purpose, step],
                key_version: self.active,
            },
            &bytes,
        )
        .map_err(|_| invalid())?;
        Ok(json!({"sealedCoordinatorV1":STANDARD.encode(envelope)}))
    }

    pub(crate) fn open<T: DeserializeOwned>(
        &self,
        database: &str,
        run: &str,
        purpose: &str,
        step: &str,
        value: &Value,
    ) -> Result<T> {
        let object = value
            .as_object()
            .filter(|o| o.len() == 1)
            .ok_or_else(invalid)?;
        let encoded = object
            .get("sealedCoordinatorV1")
            .and_then(Value::as_str)
            .ok_or_else(invalid)?;
        if encoded.len() > (sealed_value::MAX_PLAINTEXT_BYTES + 64) * 4 / 3 + 8 {
            return Err(invalid());
        }
        let envelope = STANDARD.decode(encoded).map_err(|_| invalid())?;
        let version = sealed_value::key_version(&envelope).map_err(|_| invalid())?;
        let key = self.keys.get(&version).ok_or_else(invalid)?;
        let bytes = sealed_value::open(
            key,
            &Context {
                domain: "registry-coordinator/state/v1",
                scope: &[database, run, purpose, step],
                key_version: version,
            },
            &envelope,
        )
        .map_err(|_| invalid())?;
        serde_json::from_slice(&bytes).map_err(|_| invalid())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rotation_preserves_commitments_and_retained_read_keys() {
        let a = StateKeys::new(1, BTreeMap::from([(1, [1; 32])]), [3; 32]).unwrap();
        let b = StateKeys::new(2, BTreeMap::from([(1, [1; 32]), (2, [2; 32])]), [3; 32]).unwrap();
        let old = a
            .seal("db", "run", "input", "", &json!({"private":"canary"}))
            .unwrap();
        assert_eq!(
            a.commitment("start", &[b"owner", b"key"]),
            b.commitment("start", &[b"owner", b"key"])
        );
        assert!(!old.to_string().contains("canary"));
        assert_eq!(
            b.open::<Value>("db", "run", "input", "", &old).unwrap(),
            json!({"private":"canary"})
        );
        for context in [
            ("other", "run", "input", ""),
            ("db", "other", "input", ""),
            ("db", "run", "output", ""),
            ("db", "run", "input", "step"),
        ] {
            assert!(b
                .open::<Value>(context.0, context.1, context.2, context.3, &old)
                .is_err());
        }
        let without = StateKeys::new(2, BTreeMap::from([(2, [2; 32])]), [3; 32]).unwrap();
        assert!(without
            .open::<Value>("db", "run", "input", "", &old)
            .is_err());
    }

    #[test]
    fn unregistered_versions_name_configured_versions_custody_does_not_hold() {
        let one = StateKeys::new(1, BTreeMap::from([(1, [1; 32])]), [3; 32]).unwrap();
        let both =
            StateKeys::new(1, BTreeMap::from([(1, [1; 32]), (2, [2; 32])]), [3; 32]).unwrap();
        let registered = one.custody_markers("db");
        let none = UnregisteredVersions::default();
        assert_eq!(
            one.unregistered_versions("db", &registered),
            Some(none.clone())
        );
        assert_eq!(
            both.unregistered_versions("db", &registered),
            Some(UnregisteredVersions {
                absent: vec![2],
                conflicting: vec![]
            })
        );
        // Active version 1 stays registered, which is all verify_custody checks.
        assert!(both.verify_custody("db", &registered, false).is_ok());
        assert_eq!(
            both.unregistered_versions("db", &both.custody_markers("db")),
            Some(none)
        );
        // Another database's markers, or other key bytes, are registered
        // versions apply refuses, not versions it would register.
        let conflicting = Some(UnregisteredVersions {
            absent: vec![],
            conflicting: vec![1],
        });
        assert_eq!(
            one.unregistered_versions("db", &one.custody_markers("other")),
            conflicting
        );
        assert!(one
            .verify_custody("db", &one.custody_markers("other"), true)
            .is_err());
        let other = StateKeys::new(1, BTreeMap::from([(1, [4; 32])]), [3; 32]).unwrap();
        assert_eq!(other.unregistered_versions("db", &registered), conflicting);
        assert!(other.verify_custody("db", &registered, true).is_err());
        for unreadable in [Value::Null, json!([]), json!("markers")] {
            assert_eq!(both.unregistered_versions("db", &unreadable), None);
        }
    }

    #[test]
    fn cached_custody_markers_borrow_for_bound_database_and_stay_scoped_for_others() {
        let keys =
            StateKeys::new(1, BTreeMap::from([(1, [1; 32]), (2, [2; 32])]), [3; 32]).unwrap();
        let cloned = keys.clone();
        assert!(matches!(keys.custody_markers_map("db-a"), Cow::Borrowed(_)));
        assert!(matches!(
            cloned.custody_markers_map("db-a"),
            Cow::Borrowed(_)
        ));
        assert!(matches!(keys.custody_markers_map("db-b"), Cow::Owned(_)));
        let markers_a = keys.custody_markers("db-a");
        let markers_b = keys.custody_markers("db-b");
        assert_ne!(markers_a, markers_b);
        assert!(cloned.verify_custody("db-a", &markers_a, false).is_ok());
        assert!(cloned.verify_custody("db-a", &markers_b, false).is_err());
        assert!(cloned.verify_custody("db-b", &markers_b, false).is_ok());
    }
}

// SPDX-License-Identifier: Apache-2.0
//! The runtime loader checks the envelope before decoding nested components.
//! Keep that choice local to the synchronous typed read, including rechecks.
use super::{Installation, ENVELOPE, ENVELOPE_V2};
use registry_platform_config as cfg;
use registry_platform_yaml::{ExternalId, LocalId};
use serde::{Deserialize, Deserializer};
use std::{cell::Cell, path::Path};

thread_local! {
    static EXTENDED_SETTLEMENT: Cell<bool> = const { Cell::new(false) };
}

type Loaded = Result<cfg::LoadedRuntimeConfig<Installation>, cfg::RuntimeConfigError>;

pub(crate) fn load(
    path: &Path,
    envelope: cfg::RuntimeEnvelope,
    posture: registry_platform_posture::DeclaredPosture,
) -> Loaded {
    let loader = cfg::RuntimeConfigLoader::new(envelope, posture).require_trusted_ownership();
    decode(&loader, |reader| reader.load(path))
}

pub(super) fn decode(
    loader: &cfg::RuntimeConfigLoader,
    read: impl FnOnce(&cfg::RuntimeConfigLoader) -> Loaded,
) -> Loaded {
    let current = match loader.envelope() {
        ENVELOPE => false,
        ENVELOPE_V2 => true,
        _ => {
            return Err(cfg::RuntimeConfigError::at_pointer(
                Path::new("installation.yaml"),
                "config.unsupported-api-version",
                "/apiVersion",
                "The installation version is unsupported.",
                "Use a supported FlowInstallation version.",
            ))
        }
    };
    with_version(current, || read(loader))
}

fn with_version<T>(current: bool, read: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            EXTENDED_SETTLEMENT.set(self.0);
        }
    }
    let _restore = Restore(EXTENDED_SETTLEMENT.replace(current));
    read()
}

impl Installation {
    /// Match startup's version dispatch without reading a package or secrets.
    pub fn check_offline(
        path: &Path,
        posture: registry_platform_posture::DeclaredPosture,
        environment: bool,
    ) -> cfg::RuntimeFileCheck<Self> {
        let check = |envelope| {
            with_version(envelope == ENVELOPE_V2, || {
                cfg::RuntimeConfigLoader::new(envelope, posture)
                    .require_trusted_ownership()
                    .check_offline::<Self>(path, environment, |_| cfg::DEFAULT_STAND_IN)
            })
        };
        let first = check(ENVELOPE);
        if first
            .diagnostics
            .iter()
            .any(|d| d.code == "config.unsupported-api-version")
        {
            check(ENVELOPE_V2)
        } else {
            first
        }
    }
}

// The original hook uses a local name. The extended hook names
// a field issued by the registry, with its exact spelling, when present.
pub(super) fn predecessor_field<'de, D>(de: D) -> Result<Option<ExternalId>, D::Error>
where
    D: Deserializer<'de>,
{
    if EXTENDED_SETTLEMENT.get() {
        return ExternalId::deserialize(de).map(Some);
    }
    Option::<LocalId>::deserialize(de)?
        .map(|id| ExternalId::new(id.as_str()).map_err(serde::de::Error::custom))
        .transpose()
}

pub(crate) struct Typed<T>(pub(crate) T);

pub(crate) fn required<'de, D, T>(de: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
    Typed<T>: Deserialize<'de>,
{
    if EXTENDED_SETTLEMENT.get() {
        Typed::<T>::deserialize(de).map(|selection| selection.0)
    } else {
        T::deserialize(de)
    }
}

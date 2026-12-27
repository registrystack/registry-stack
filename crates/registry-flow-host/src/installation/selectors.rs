// SPDX-License-Identifier: Apache-2.0
//! The runtime loader checks the envelope before decoding nested components.
//! Keep that choice local to the synchronous typed read, including rechecks.
use super::{Installation, ENVELOPE, ENVELOPE_V2};
use registry_platform_config as cfg;
use serde::{Deserialize, Deserializer};
use std::{cell::Cell, path::Path};

thread_local! {
    static USE_TYPE: Cell<bool> = const { Cell::new(false) };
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
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            USE_TYPE.set(self.0);
        }
    }
    let _restore = Restore(USE_TYPE.replace(current));
    read(loader)
}

pub(crate) struct Typed<T>(pub(crate) T);

pub(crate) fn required<'de, D, T>(de: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
    Typed<T>: Deserialize<'de>,
{
    if USE_TYPE.get() {
        Typed::<T>::deserialize(de).map(|selection| selection.0)
    } else {
        T::deserialize(de)
    }
}

pub(crate) fn optional<'de, D, T>(de: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
    Typed<T>: Deserialize<'de>,
{
    if USE_TYPE.get() {
        Option::<Typed<T>>::deserialize(de).map(|value| value.map(|selection| selection.0))
    } else {
        Option::<T>::deserialize(de)
    }
}

// Derive the platform reader's external enum visitor from the same fields as
// the original enum. Its legacy decoder and delivery pin serializer stay intact.
macro_rules! versioned {
    ($(#[$attr:meta])* $vis:vis enum $model:ident { $($fields:tt)* }) => {
        $(#[$attr])* $vis enum $model { $($fields)* }
        const _: () = {
            type Target = $model;
            #[derive(::serde::Deserialize)]
            #[serde(remote = "Target", deny_unknown_fields, rename_all = "kebab-case", rename_all_fields = "camelCase")]
            enum Members { $($fields)* }
            impl $crate::installation::selectors::Typed<Target> {
                fn deserialize<'de, D: ::serde::Deserializer<'de>>(de: D) -> ::std::result::Result<Self, D::Error> {
                    Members::deserialize(de).map(Self)
                }
            }
            registry_platform_yaml::tagged_union!($crate::installation::selectors::Typed<Target>);
        };
    };
}
pub(crate) use versioned;

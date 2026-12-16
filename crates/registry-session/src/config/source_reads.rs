// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use registry_platform_yaml::LocalId;
use serde::Deserialize;

use super::{
    ClusterName, Finding, GatewayAddress, ModuleAudience, ModuleConfig, ModuleProduct,
    RuntimeConfig, SourceProfile,
};

/// The source audience, per-kind profile and fixed BReg cluster for the review door.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceReadsConfig {
    pub source_audience: ModuleAudience,
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema::source_profiles_schema")
    )]
    pub source_profiles: BTreeMap<LocalId, SourceProfile>,
    pub upstream: ClusterName,
}

impl RuntimeConfig {
    #[must_use]
    pub fn source_reads(&self) -> Option<(&ModuleConfig, &SourceReadsConfig)> {
        self.modules
            .iter()
            .find_map(|module| module.source_reads.as_ref().map(|reads| (module, reads)))
    }

    #[must_use]
    pub fn review_door(&self) -> Option<&GatewayAddress> {
        self.gateway
            .as_ref()?
            .internal_doors
            .as_ref()?
            .review
            .as_ref()
    }

    pub(crate) fn review_audience(&self) -> Option<&str> {
        self.module_audience(self.source_reads()?.0)
    }

    /// The unique BReg module whose cluster is fixed by `sourceReads`.
    pub(crate) fn review_source(&self, reads: &SourceReadsConfig) -> Option<&ModuleConfig> {
        let mut modules = self.modules.iter().filter(|module| {
            module.product == Some(ModuleProduct::Breg)
                && module
                    .upstream
                    .as_ref()
                    .is_some_and(|upstream| upstream.cluster == reads.upstream)
        });
        let source = modules.next()?;
        modules.next().is_none().then_some(source)
    }
}

pub(super) fn findings(
    config: &RuntimeConfig,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    let mut present = false;
    for (index, module) in config.modules.iter().enumerate() {
        let Some(reads) = &module.source_reads else {
            continue;
        };
        let base = format!("/modules/{index}/sourceReads");
        if present || module.product != Some(ModuleProduct::Casework) {
            findings.push(Finding::new(
                "platform.session-runtime.source-reads-casework",
                &base,
                "sourceReads belongs to one module with product: casework",
                "Keep sourceReads on a single Casework module.",
            ));
        }
        present = true;
        if !module.sign_ins.as_ref().is_some_and(|kinds| {
            kinds.len() == reads.source_profiles.len()
                && kinds
                    .iter()
                    .all(|kind| reads.source_profiles.contains_key(kind))
        }) {
            findings.push(Finding::new(
                "platform.session-runtime.source-reads-profiles", &format!("{base}/sourceProfiles"),
                "sourceProfiles must map every sign-in kind listed in the Casework module's signIns",
                "List the module's sign-in kinds and write one source profile for each.",
            ));
        }
        source_findings(config, module, reads, &base, defers, findings);
    }
    listener_findings(config, present, defers, findings);
}

fn source_findings(
    config: &RuntimeConfig,
    module: &ModuleConfig,
    reads: &SourceReadsConfig,
    base: &str,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    if defers(&format!("{base}/upstream"))
        || config.modules.iter().enumerate().any(|(index, other)| {
            other.product == Some(ModuleProduct::Breg)
                && defers(&format!("/modules/{index}/upstream/cluster"))
        })
    {
        return;
    }
    let Some(source) = config.review_source(reads) else {
        findings.push(Finding::new(
            "platform.session-runtime.source-reads-upstream",
            &format!("{base}/upstream"),
            "upstream must name the cluster of exactly one BReg module",
            "Set upstream to the cluster of the BReg module Casework reads.",
        ));
        return;
    };
    if defers(&format!("{base}/sourceAudience"))
        || defers("/personAudience")
        || config.modules.iter().enumerate().any(|(index, candidate)| {
            (candidate.id == source.id || candidate.id == module.id)
                && defers(&format!("/modules/{index}/audience"))
        })
    {
        return;
    }
    let audience = config.audience_of(&reads.source_audience);
    if audience.is_none()
        || audience == config.module_audience(module)
        || audience != config.module_audience(source)
    {
        findings.push(Finding::new(
            "platform.session-runtime.source-reads-audience",
            &format!("{base}/sourceAudience"),
            "sourceAudience must equal the BReg module's audience and differ from Casework's",
            "Set sourceAudience to the source BReg module's audience.",
        ));
    }
}

fn listener_findings(
    config: &RuntimeConfig,
    present: bool,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    let check = config.review_check_listener;
    if check.is_some() != present {
        findings.push(Finding::new(
            "platform.session-runtime.review-check-listener-required-with-source-reads",
            "/reviewCheckListener",
            "reviewCheckListener and sourceReads must be configured together",
            "Set reviewCheckListener to a private loopback address for sourceReads.",
        ));
    }
    if let Some(check) = check.filter(|_| !defers("/reviewCheckListener")) {
        let conflicts = [
            (Some(config.listener.bind), "/listener/bind"),
            (Some(config.check_listener), "/checkListener"),
            (config.pass_check_listener, "/passCheckListener"),
        ];
        if !check.ip().is_loopback()
            || conflicts
                .iter()
                .any(|(other, pointer)| *other == Some(check) && !defers(pointer))
        {
            findings.push(Finding::new(
                "platform.session-runtime.review-check-listener-private",
                "/reviewCheckListener",
                "reviewCheckListener needs a distinct loopback address",
                "Bind a loopback address used only by the gateway's review check.",
            ));
        }
    }
    let Some(gateway) = &config.gateway else {
        return;
    };
    let service = &gateway.service;
    let port = service.review_check_port;
    if port.is_some() != present
        || port.is_some_and(|port| {
            port == service.public_port
                || port == service.check_port
                || service.pass_check_port == Some(port)
                || check.is_some_and(|bind| {
                    !defers("/reviewCheckListener")
                        && u32::from(bind.socket_addr().port()) != port.get()
                })
        })
    {
        findings.push(Finding::new(
            "platform.session-runtime.review-check-port",
            "/gateway/service/reviewCheckPort",
            "sourceReads requires a distinct gateway.service.reviewCheckPort matching reviewCheckListener",
            "Name the port of reviewCheckListener when using sourceReads.",
        ));
    }
    const DOOR: &str = "/gateway/internalDoors/review";
    let door = config.review_door();
    if door.is_some() != present {
        findings.push(Finding::new(
            "platform.session-runtime.review-door-required-with-source-reads",
            DOOR,
            "gateway.internalDoors.review and sourceReads must be configured together",
            "Name the private address Casework reaches when using sourceReads.",
        ));
    }
    if let Some(door) = door.filter(|_| !defers(DOOR)) {
        let bind = door.socket_addr();
        let loopback = bind.is_some_and(|bind| bind.ip().to_canonical().is_loopback());
        if loopback && !config.preview_root() {
            findings.push(Finding::new(
                "platform.session-runtime.review-door-loopback",
                DOOR,
                "a loopback review door puts Casework in the review check's network namespace",
                "Use a Unix socket or a private address Casework reaches from its own network namespace.",
            ));
        }
        let private =
            door.unix_path().is_some() || bind.is_some_and(|bind| config.private_door_socket(bind));
        if private && bind.is_some_and(|bind| bind.ip().is_unspecified()) {
            findings.push(Finding::warning(
                "platform.session-runtime.review-door-unspecified",
                DOOR,
                "gateway.internalDoors.review binds the unspecified address in a private container network",
                "Restrict this port to Casework with a network policy.",
            ));
        }
        let conflicts = [
            (Some(config.listener.bind), "/listener/bind"),
            (Some(config.check_listener), "/checkListener"),
            (config.pass_check_listener, "/passCheckListener"),
            (config.machine_check_listener, "/machineCheckListener"),
            (config.webhook_check_listener, "/webhookCheckListener"),
            (check, "/reviewCheckListener"),
        ];
        let occupied = conflicts.iter().any(|(other, pointer)| {
            !defers(pointer)
                && bind
                    .zip(other.map(|other| other.socket_addr()))
                    .is_some_and(|(bind, other)| super::door_sockets_overlap(bind, other))
        }) || [
            (config.internal_door(), "/gateway/internalDoors/functions"),
            (config.function_host(), "/gateway/functionHost/address"),
        ]
        .iter()
        .any(|(other, pointer)| {
            !defers(pointer)
                && (*other == Some(door)
                    || bind
                        .zip(other.and_then(GatewayAddress::socket_addr))
                        .is_some_and(|(bind, other)| super::door_sockets_overlap(bind, other)))
        });
        if (!private && !loopback) || occupied {
            findings.push(Finding::new(
                "platform.session-runtime.review-door-private",
                DOOR,
                "the review door needs its own private numeric address or Unix socket",
                "Bind an address only Casework can reach.",
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::config::tests::findings_of;

    fn development_preview(text: &str) -> String {
        text.replace("bind: 10.0.0.5:8120", "bind: 127.0.0.1:8120")
            .replace("checkListener: 10.0.0.5:8121", "checkListener: 127.0.0.1:8121")
            .replace("operator-controlled-upstream", "development-loopback")
            .replace(
                "publicOrigin: https://app.example",
                "publicOrigin: http://127.0.0.1:8120\ncookieNamespace: \"00000000000040008000000000000123\"",
            )
            .replace("https://id.example", "http://127.0.0.1:9000")
    }

    #[test]
    fn a_review_door_cannot_share_the_review_checks_loopback_network() {
        let valid = include_str!("../../tests/gateway/runtime-review.yaml");
        for address in ["127.0.0.1:8131", "[::1]:8131"] {
            let changed = valid.replace(
                "review: unix:/run/registry/doors/review.sock",
                &format!("review: \"{address}\""),
            );
            let findings = findings_of(&changed);
            assert!(
                findings
                    .iter()
                    .any(|(code, pointer)| code.ends_with("review-door-loopback")
                        && pointer == "/gateway/internalDoors/review"),
                "{address}: {findings:?}"
            );
        }
    }

    #[test]
    fn a_preview_run_may_reserve_a_numeric_loopback_review_door() {
        let valid = include_str!("../../tests/gateway/runtime-review.yaml");
        let loopback = valid.replace(
            "review: unix:/run/registry/doors/review.sock",
            "review: 127.0.0.1:8131",
        );
        let preview = development_preview(&loopback);
        let findings = findings_of(&preview);
        assert!(
            !findings.iter().any(|(code, pointer)| {
                code.ends_with("review-door-loopback") && pointer == "/gateway/internalDoors/review"
            }),
            "{findings:?}"
        );

        let without_namespace = preview.replace(
            "cookieNamespace: \"00000000000040008000000000000123\"\n",
            "",
        );
        let findings = findings_of(&without_namespace);
        assert!(
            findings.iter().any(|(code, pointer)| {
                code.ends_with("review-door-loopback") && pointer == "/gateway/internalDoors/review"
            }),
            "{findings:?}"
        );

        let (_directory, path) = crate::config::tests::written(&preview);
        assert!(
            crate::config::RuntimeConfig::load(&path, crate::config::tests::TEST_PRODUCTION)
                .is_err()
        );
    }

    #[test]
    fn a_review_door_uses_a_private_address_or_a_socket() {
        let valid = include_str!("../../tests/gateway/runtime-review.yaml");
        let at = |address, container| {
            let text = valid.replace(
                "review: unix:/run/registry/doors/review.sock",
                &format!("review: \"{address}\""),
            );
            if container {
                text.replace(
                    "  tlsTermination:",
                    "  networkExposure: container-private\n  tlsTermination:",
                )
            } else {
                text
            }
        };
        let codes = |text: &str| {
            findings_of(text)
                .into_iter()
                .filter_map(|(code, pointer)| {
                    (pointer == "/gateway/internalDoors/review").then_some(code)
                })
                .collect::<Vec<_>>()
        };
        for (address, container, expected) in [
            ("unix:/run/registry/doors/review.sock", false, &[][..]),
            ("10.0.0.9:8131", false, &[][..]),
            (
                "0.0.0.0:8131",
                true,
                &["platform.session-runtime.review-door-unspecified"][..],
            ),
            (
                "0.0.0.0:8131",
                false,
                &["platform.session-runtime.review-door-private"][..],
            ),
            (
                "192.0.2.3:8131",
                true,
                &["platform.session-runtime.review-door-private"][..],
            ),
        ] {
            assert_eq!(codes(&at(address, container)), expected, "{address}");
        }
        assert!(codes(&at("0.0.0.0:8125", true))
            .iter()
            .any(|code| code.ends_with("review-door-private")));
    }

    #[test]
    fn review_config_refuses_wrong_products_profiles_and_shared_listeners() {
        let valid = include_str!("../../tests/gateway/runtime-review.yaml");
        for (from, to, code) in [
            (
                "      upstream: registry\n",
                "      upstream: documents\n",
                "source-reads-upstream",
            ),
            (
                "      sourceProfiles: {staff: reviewer}",
                "      sourceProfiles: {citizen: reviewer}",
                "source-reads-profiles",
            ),
            (
                "      sourceAudience: person",
                "      sourceAudience: https://casework.example/api",
                "source-reads-audience",
            ),
            (
                "reviewCheckListener: 127.0.0.1:8125",
                "reviewCheckListener: 127.0.0.1:8124",
                "review-check-listener-private",
            ),
            ("    reviewCheckPort: 8125\n", "", "review-check-port"),
            (
                "    review: unix:/run/registry/doors/review.sock",
                "    review: unix:/run/registry/doors/functions.sock",
                "review-door-private",
            ),
        ] {
            let changed = valid.replace(from, to);
            assert_ne!(changed, valid);
            let findings = findings_of(&changed);
            assert!(
                findings.iter().any(|(found, _)| found.ends_with(code)),
                "{findings:?}"
            );
        }
    }
}

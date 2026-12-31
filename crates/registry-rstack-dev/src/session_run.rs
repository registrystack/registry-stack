// SPDX-License-Identifier: Apache-2.0

//! The run's call-context keys and the development-loopback Session runtime for a browser preview.

use std::{
    collections::BTreeSet,
    env,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};

use anyhow::{ensure, Context, Result};
use registry_platform_config::{session_functions::SessionFunctionsBlock, DatabaseTransport};
use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
use serde_json::{json, Value};

use super::{bindings::encode_private_jwk, ports::ReservedListener, write_private};

pub(super) const ISSUER_PREFIX: &str = "/_rstack/issuer";
pub(super) const SIGN_IN: &str = "preview";
pub(super) const ROLE_AUDIENCE: &str = "urn:registry-stack:rstack:preview:person-roles";
pub(super) const ROLE_LIFETIME: u64 = 300;
pub(super) const CLIENT: &str = "rstack-preview";
pub(super) const CALLBACK_PATH: &str = "/session/callback";
pub(super) const SIGN_IN_PATH: &str = "/session/sign-in";
pub(super) const CLIENT_SECRET: &str = "session-client-secret";
pub(super) const AUDIT_KEY: &str = "session-audit-key";
pub(super) const RUNTIME_FILE: &str = "session-runtime.json";
pub(super) const CALL_CONTEXT_KEY: &str = "session-call-context-key";
/// The file prefix of the run's Session database URLs, staged once per run.
pub(super) const STORE: &str = "session";
/// The run's Session sealing key, 32 random bytes staged once per run.
pub(super) const SEALING_KEY: &str = "session-sealing-key";
const CALL_CONTEXT_JWKS: &str = "session-call-context-jwks";

/// Shared by the run's product verifiers and every preview Session generation.
pub(super) struct PreviewCallContext {
    pub origin: String,
    // Without a preview, keep the origin reserved for the run without serving it.
    pub(super) _reservation: Option<ReservedListener>,
}

impl PreviewCallContext {
    pub(super) fn prepare(run: &Path, origin: &str) -> Result<Self> {
        Self::write_keys(run)
            .map_err(|_| anyhow::anyhow!("cannot prepare Session call-context keys"))?;
        Ok(Self {
            origin: origin.to_owned(),
            _reservation: None,
        })
    }

    pub(super) fn unserved(run: &Path) -> Result<Self> {
        let listener = reserve_listener()?;
        let mut context = Self::prepare(run, &format!("http://{}", listener.local_addr()?))?;
        context._reservation = Some(listener);
        Ok(context)
    }

    pub(super) fn verifier(&self) -> Value {
        json!({
            "trustDomain": self.origin,
            "jwksSource": {"type": "static", "documentRef": format!("secret:file/{CALL_CONTEXT_JWKS}")},
        })
    }

    pub(super) fn public_jwks_path(root: &Path) -> PathBuf {
        root.join(CALL_CONTEXT_JWKS)
    }

    fn write_keys(run: &Path) -> Result<()> {
        let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256)?;
        let jwks = serde_json::to_vec(&json!({"keys": [key.public()]}))?;
        write_private(&run.join(CALL_CONTEXT_KEY), &encode_private_jwk(&key)?)?;
        write_private(&Self::public_jwks_path(run), &jwks)
    }
}

pub(super) fn binary() -> Result<PathBuf> {
    let binary = env::var_os("RSTACK_SESSION_BIN")
        .map(PathBuf::from)
        .context("Browser previews need Registry Session. Run rstack install session, or set RSTACK_SESSION_BIN to a source build of registry-session.")?;
    let binary = binary
        .canonicalize()
        .context("Registry Session binary not found. Check RSTACK_SESSION_BIN or run rstack install session.")?;
    ensure!(binary.is_file(), "Registry Session binary must be a file");
    Ok(binary)
}

pub(super) fn reserve_listener() -> Result<ReservedListener> {
    ReservedListener::bind((Ipv4Addr::LOCALHOST, 0))
        .context("cannot reserve a Registry Session loopback listener")
        .map_err(super::operational)
}

pub(super) struct SessionModule<'a> {
    pub id: &'a str,
    pub product: &'a str,
    pub audience: &'a str,
    pub admits_people: bool,
}

pub(super) struct SessionReview<'a> {
    pub check: SocketAddr,
    pub relay: SocketAddr,
    pub source_module: &'a str,
    pub source_audience: &'a str,
    pub profile: &'a str,
}

pub(super) struct SessionFunctionGateway {
    pub door: SocketAddr,
    pub host: SocketAddr,
}

pub(super) fn check_audiences(modules: &[SessionModule<'_>]) -> Result<()> {
    let audiences = modules
        .iter()
        .filter(|module| module.admits_people)
        .map(|module| module.audience)
        .collect::<BTreeSet<_>>();
    ensure!(
        audiences.len() <= 4,
        "A preview sign-in supports four product audiences. This preview reaches {}.",
        modules
            .iter()
            .filter(|module| module.admits_people)
            .map(|module| module.id)
            .collect::<Vec<_>>()
            .join(", "),
    );
    Ok(())
}

pub(super) struct SessionRuntime<'a> {
    pub run_id: &'a str,
    pub call_context: &'a PreviewCallContext,
    pub issuer: &'a str,
    pub public: SocketAddr,
    pub check: SocketAddr,
    pub pass: Option<SocketAddr>,
    /// The check listener for served webhook functions, when any is served.
    pub webhook: Option<SocketAddr>,
    /// How Session reaches the run's database, where it keeps its sessions.
    pub store: DatabaseTransport,
    pub person_audience: Option<&'a str>,
    pub modules: &'a [SessionModule<'a>],
    pub scopes: &'a [String],
    pub functions: Option<&'a SessionFunctionsBlock>,
    pub review: Option<SessionReview<'a>>,
    pub function_gateway: Option<SessionFunctionGateway>,
}

impl SessionRuntime<'_> {
    pub(super) fn document(&self, run: &Path) -> Value {
        let issuer = self.issuer;
        // Tokens and verifiers use the loopback issuer identifier. Browser
        // navigation alone uses the issuer routes published by the gateway.
        let origin = &self.call_context.origin;
        let browser_issuer = if origin.starts_with("https://") {
            format!("{origin}{ISSUER_PREFIX}")
        } else {
            issuer.to_owned()
        };
        let modules: Vec<_> = self
            .modules
            .iter()
            .map(|module| {
                let mut configured = json!({
                    "id": module.id,
                    "product": module.product,
                    "prefix": format!("/registry/{}/", module.id),
                    "audience": module.audience,
                });
                if !module.admits_people {
                    configured["signIns"] = json!([]);
                }
                if let Some(review) = &self.review {
                    configured["upstream"] = json!({
                        "cluster": module.id,
                        "prefixRewrite": "/",
                    });
                    if module.product == "casework" && module.admits_people {
                        configured["signIns"] = json!([SIGN_IN]);
                        configured["sourceReads"] = json!({
                            "sourceAudience": review.source_audience,
                            "sourceProfiles": {(SIGN_IN): review.profile},
                            "upstream": review.source_module,
                        });
                    }
                }
                configured
            })
            .collect();
        let mut document = json!({
            "apiVersion": "id.registrystack.org/formats/platform/session-runtime/v1alpha1",
            "kind": "PlatformSessionRuntimeConfig",
            "listener": {
                "bind": self.public,
                "tlsTermination": "development-loopback",
            },
            "checkListener": self.check,
            "publicOrigin": origin,
            "callContext": {"signingKeyRef": format!("secret:file/{CALL_CONTEXT_KEY}")},
            "cookieNamespace": self.run_id,
            "secretProviders": {"file": {"root": run}},
            "issuer": {
                "id": issuer,
                "authorization": format!("{browser_issuer}/authorize"),
                "token": format!("{issuer}/token"),
                "endSession": format!("{browser_issuer}/logout"),
                "revocation": format!("{issuer}/revoke"),
                "jwks": format!("{issuer}/jwks"),
            },
            "modules": modules,
            "pages": [{"prefix": "/", "signIn": SIGN_IN}],
            "signIns": {
                (SIGN_IN): {
                    "clientId": CLIENT,
                    "clientSecretRef": format!("secret:file/{CLIENT_SECRET}"),
                    "scopes": self.scopes,
                }
            },
            "me": {"claims": ["sub", "name", "email", "email_verified", "rstack_dev_actor"]},
            // Every Session process of the run reuses the database and key
            // staged when the run started, so sessions outlive a restart.
            "session": {"store": {
                "database": super::products::database_config(run, STORE, self.store),
                "sealingKeys": {"current": {
                    "version": 1,
                    "keyRef": format!("secret:file/{SEALING_KEY}"),
                }},
            }},
            "audit": {
                "hashKeyRef": format!("secret:file/{AUDIT_KEY}"),
                "path": run.join("session-audit.jsonl"),
                "retentionDays": 90,
            },
        });
        if let Some(audience) = self.person_audience {
            document["personAudience"] = json!(audience);
        }
        if let Some(functions) = self.functions {
            document["functions"] = json!(functions);
            // The loopback gateway checks the actor before asking Session to
            // admit each page function. Leave room for normal page traffic.
            document["rateLimits"] = json!({
                "perPerson": {"requestsPerMinute": 6000, "burst": 120},
            });
        }
        if let Some(pass) = self.pass {
            document["passCheckListener"] = json!(pass);
        }
        if let Some(webhook) = self.webhook {
            document["webhookCheckListener"] = json!(webhook);
        }
        if let Some(review) = &self.review {
            document["reviewCheckListener"] = json!(review.check);
            document["pages"][0]["upstream"] = json!({
                "cluster": "preview",
                "prefixRewrite": "/",
            });
            let mut service = json!({
                "host": "127.0.0.1",
                "publicPort": self.public.port(),
                "checkPort": self.check.port(),
                "reviewCheckPort": review.check.port(),
            });
            if let Some(pass) = self.pass {
                service["passCheckPort"] = json!(pass.port());
            }
            if let Some(webhook) = self.webhook {
                service["webhookCheckPort"] = json!(webhook.port());
            }
            let mut doors = json!({"review": review.relay});
            let mut gateway = json!({
                "service": service,
                "internalDoors": doors,
            });
            if let Some(functions) = &self.function_gateway {
                doors["functions"] = json!(functions.door);
                gateway["internalDoors"] = doors;
                gateway["functionHost"] = json!({"address": functions.host});
            }
            document["gateway"] = gateway;
        }
        document
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_call_context_write_failure_does_not_disclose_run_values() {
        let run = tempfile::tempdir().unwrap();
        let missing = run.path().join("private-path-canary");
        let error = PreviewCallContext::prepare(&missing, "https://origin.example.test")
            .err()
            .expect("missing run directory must refuse preparation");
        assert!(format!("{error:#}") == "cannot prepare Session call-context keys");
    }

    #[test]
    fn a_casework_review_runtime_names_the_real_session_and_gateway_topology() {
        let modules = [
            SessionModule {
                id: "registry",
                product: "breg",
                audience: "urn:registry",
                admits_people: true,
            },
            SessionModule {
                id: "reviews",
                product: "casework",
                audience: "urn:casework",
                admits_people: true,
            },
        ];
        let run = tempfile::tempdir().unwrap();
        let mut runtime = SessionRuntime {
            run_id: "00000000000040008000000000000123",
            call_context: &PreviewCallContext::prepare(
                run.path(),
                &format!("http://{}:41000", Ipv4Addr::LOCALHOST),
            )
            .unwrap(),
            issuer: "http://127.0.0.1:41001",
            public: "127.0.0.1:41002".parse().unwrap(),
            check: "127.0.0.1:41003".parse().unwrap(),
            pass: None,
            webhook: None,
            store: DatabaseTransport::LoopbackPlaintext,
            person_audience: Some("urn:registry"),
            modules: &modules,
            scopes: &[],
            functions: None,
            review: Some(SessionReview {
                check: "127.0.0.1:41004".parse().unwrap(),
                relay: "127.0.0.1:41005".parse().unwrap(),
                source_module: "registry",
                source_audience: "urn:registry",
                profile: "reviewer",
            }),
            function_gateway: None,
        };

        let document = runtime.document(run.path());
        assert_eq!(
            document["me"]["claims"],
            json!(["sub", "name", "email", "email_verified", "rstack_dev_actor"])
        );
        assert_eq!(document["reviewCheckListener"], "127.0.0.1:41004");
        assert_eq!(
            document["gateway"]["service"],
            json!({
                "host": "127.0.0.1",
                "publicPort": 41002,
                "checkPort": 41003,
                "reviewCheckPort": 41004,
            })
        );
        assert_eq!(
            document["gateway"]["internalDoors"]["review"],
            "127.0.0.1:41005"
        );
        assert_eq!(
            document["modules"][0]["upstream"],
            json!({"cluster": "registry", "prefixRewrite": "/"})
        );
        assert_eq!(document["modules"][1]["signIns"], json!([SIGN_IN]));
        assert_eq!(
            document["modules"][1]["sourceReads"],
            json!({
                "sourceAudience": "urn:registry",
                "sourceProfiles": {(SIGN_IN): "reviewer"},
                "upstream": "registry",
            })
        );
        assert_eq!(document["pages"][0]["upstream"]["cluster"], "preview");
        assert!(document.get("webhookCheckListener").is_none());

        // A served webhook adds its own check listener, and the gateway
        // service names its port.
        runtime.pass = Some("127.0.0.1:41006".parse().unwrap());
        runtime.webhook = Some("127.0.0.1:41007".parse().unwrap());
        let document = runtime.document(Path::new("/private/run"));
        assert_eq!(document["webhookCheckListener"], "127.0.0.1:41007");
        assert_eq!(
            document["gateway"]["service"],
            json!({
                "host": "127.0.0.1",
                "publicPort": 41002,
                "checkPort": 41003,
                "reviewCheckPort": 41004,
                "passCheckPort": 41006,
                "webhookCheckPort": 41007,
            })
        );
    }

    #[test]
    fn a_fifth_preview_audience_is_refused_with_the_product_names() {
        let names = ["businesses", "permits", "casework", "flow", "messages"];
        let modules = names.map(|name| SessionModule {
            id: name,
            product: "breg",
            audience: name,
            admits_people: true,
        });
        assert!(check_audiences(&modules[..4]).is_ok());
        let error = check_audiences(&modules).expect_err("a fifth audience is refused");
        let message = error.to_string();
        assert!(message.contains("four"));
        for name in names {
            assert!(message.contains(name), "missing product {name}");
        }
    }

    #[test]
    fn loopback_preview_allows_a_burst_of_function_actor_checks() {
        let listener = "127.0.0.1:4200".parse().unwrap();
        let functions = serde_json::from_value(json!({
            "serviceId": "permits",
            "declarationDigest": format!("sha256:{}", "a".repeat(64)),
            "entries": {"print": {
                "prefix": "/api/functions/print",
                "callers": {"page": {"signIns": [SIGN_IN], "roles": []}},
                "timeoutSeconds": 1,
            }},
        }))
        .unwrap();
        let run = tempfile::tempdir().unwrap();
        let mut runtime = SessionRuntime {
            run_id: "00000000000040008000000000000123",
            call_context: &PreviewCallContext::prepare(
                run.path(),
                &format!("http://{}:4201", Ipv4Addr::LOCALHOST),
            )
            .unwrap(),
            issuer: "http://127.0.0.1:4202",
            public: listener,
            check: listener,
            pass: None,
            webhook: None,
            store: DatabaseTransport::LoopbackPlaintext,
            person_audience: Some("urn:example:person"),
            modules: &[],
            scopes: &[],
            functions: Some(&functions),
            review: None,
            function_gateway: None,
        };
        let document = runtime.document(run.path());
        let jwks = std::fs::read(run.path().join(CALL_CONTEXT_JWKS)).unwrap();
        assert_eq!(
            document["rateLimits"]["perPerson"],
            json!({"requestsPerMinute": 6000, "burst": 120})
        );
        assert!(document["rateLimits"].get("globalSignIn").is_none());
        runtime.functions = None;
        let replacement = runtime.document(run.path());
        assert!(replacement.get("rateLimits").is_none());
        assert!(replacement["callContext"] == document["callContext"]);
        assert!(std::fs::read(run.path().join(CALL_CONTEXT_JWKS)).unwrap() == jwks);
    }

    #[test]
    fn every_preview_session_keeps_its_sessions_in_the_runs_one_store() {
        let run = tempfile::tempdir().unwrap();
        let listener = "127.0.0.1:4300".parse().unwrap();
        let mut runtime = SessionRuntime {
            run_id: "00000000000040008000000000000123",
            call_context: &PreviewCallContext::prepare(
                run.path(),
                &format!("http://{}:4301", Ipv4Addr::LOCALHOST),
            )
            .unwrap(),
            issuer: "http://127.0.0.1:4302",
            public: listener,
            check: listener,
            pass: None,
            webhook: None,
            store: DatabaseTransport::LoopbackPlaintext,
            person_audience: Some("urn:example:person"),
            modules: &[],
            scopes: &[],
            functions: None,
            review: None,
            function_gateway: None,
        };
        let sealing_keys = json!({
            "current": {"version": 1, "keyRef": "secret:file/session-sealing-key"}
        });
        let document = runtime.document(run.path());
        assert_eq!(
            document["session"],
            json!({"store": {
                "database": {
                    "runtimeUrlRef": "secret:file/session-runtime-url",
                    "migrationUrlRef": "secret:file/session-migration-url",
                    "transport": "loopback-plaintext",
                },
                "sealingKeys": sealing_keys,
            }})
        );
        // A replacement generation reuses the same database and key.
        runtime.webhook = Some("127.0.0.1:4303".parse().unwrap());
        assert_eq!(runtime.document(run.path())["session"], document["session"]);

        // Over verified TLS, the run's CA is named when it has one.
        runtime.store = DatabaseTransport::VerifiedTls;
        let tls = runtime.document(run.path());
        assert_eq!(
            tls["session"]["store"]["database"],
            json!({
                "runtimeUrlRef": "secret:file/session-runtime-url",
                "migrationUrlRef": "secret:file/session-migration-url",
            })
        );
        write_private(&run.path().join("postgres-ca"), b"test-ca-pem").unwrap();
        let tls = runtime.document(run.path());
        assert_eq!(
            tls["session"]["store"]["database"]["caBundleRef"],
            "secret:file/postgres-ca"
        );
        assert_eq!(tls["session"]["store"]["sealingKeys"], sealing_keys);
    }
}

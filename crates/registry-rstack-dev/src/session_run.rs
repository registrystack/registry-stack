// SPDX-License-Identifier: Apache-2.0

//! The development-loopback Session runtime for a browser preview.

use std::{
    collections::BTreeSet,
    env,
    net::{Ipv4Addr, SocketAddr, TcpListener},
    path::{Path, PathBuf},
};

use anyhow::{ensure, Context, Result};
use registry_platform_config::session_functions::SessionFunctionsBlock;
use serde_json::{json, Value};

pub(super) const ISSUER_PREFIX: &str = "/_rstack/issuer";
pub(super) const SIGN_IN: &str = "preview";
pub(super) const CLIENT: &str = "rstack-preview";
pub(super) const CALLBACK_PATH: &str = "/session/callback";
pub(super) const SIGN_IN_PATH: &str = "/session/sign-in";
pub(super) const CLIENT_SECRET: &str = "session-client-secret";
pub(super) const AUDIT_KEY: &str = "session-audit-key";
pub(super) const RUNTIME_FILE: &str = "session-runtime.json";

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

pub(super) fn reserve_listener() -> Result<TcpListener> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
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
    pub application_origin: &'a str,
    pub issuer: &'a str,
    pub public: SocketAddr,
    pub check: SocketAddr,
    pub pass: Option<SocketAddr>,
    pub person_audience: &'a str,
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
        let browser_issuer = if self.application_origin.starts_with("https://") {
            format!("{}{ISSUER_PREFIX}", self.application_origin)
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
            "publicOrigin": self.application_origin,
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
            "personAudience": self.person_audience,
            "modules": modules,
            "pages": [{"prefix": "/", "signIn": SIGN_IN}],
            "signIns": {
                (SIGN_IN): {
                    "clientId": CLIENT,
                    "clientSecretRef": format!("secret:file/{CLIENT_SECRET}"),
                    "scopes": self.scopes,
                }
            },
            "me": {"claims": ["sub", "name", "rstack_dev_actor"]},
            "audit": {
                "hashKeyRef": format!("secret:file/{AUDIT_KEY}"),
                "path": run.join("session-audit.jsonl"),
            },
        });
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
    fn loopback_session_runtime_keeps_its_serialized_form() {
        let runtime = SessionRuntime {
            run_id: "0123456789abcdef0123456789abcdef",
            application_origin: "http://127.0.0.1:41000",
            issuer: "http://127.0.0.1:41001",
            public: "127.0.0.1:41002".parse().unwrap(),
            check: "127.0.0.1:41003".parse().unwrap(),
            pass: None,
            person_audience: "urn:test:people",
            modules: &[],
            scopes: &["registry:read".to_owned()],
            functions: None,
            review: None,
            function_gateway: None,
        };
        let bytes = serde_json::to_string(&runtime.document(Path::new("/run/preview"))).unwrap();
        assert_eq!(
            bytes,
            concat!(
                r#"{"apiVersion":"id.registrystack.org/formats/platform/session-runtime/v1alpha1","#,
                r#""audit":{"hashKeyRef":"secret:file/session-audit-key","path":"/run/preview/session-audit.jsonl"},"#,
                r#""checkListener":"127.0.0.1:41003","cookieNamespace":"0123456789abcdef0123456789abcdef","#,
                r#""issuer":{"authorization":"http://127.0.0.1:41001/authorize","endSession":"http://127.0.0.1:41001/logout","#,
                r#""id":"http://127.0.0.1:41001","jwks":"http://127.0.0.1:41001/jwks","revocation":"http://127.0.0.1:41001/revoke","#,
                r#""token":"http://127.0.0.1:41001/token"},"kind":"PlatformSessionRuntimeConfig","#,
                r#""listener":{"bind":"127.0.0.1:41002","tlsTermination":"development-loopback"},"#,
                r#""me":{"claims":["sub","name","rstack_dev_actor"]},"modules":[],"pages":[{"prefix":"/","signIn":"preview"}],"#,
                r#""personAudience":"urn:test:people","publicOrigin":"http://127.0.0.1:41000","secretProviders":{"file":{"root":"/run/preview"}},"#,
                r#""signIns":{"preview":{"clientId":"rstack-preview","clientSecretRef":"secret:file/session-client-secret","scopes":["registry:read"]}}}"#,
            )
        );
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
        let runtime = SessionRuntime {
            run_id: "00000000000040008000000000000123",
            application_origin: "http://127.0.0.1:41000",
            issuer: "http://127.0.0.1:41001",
            public: "127.0.0.1:41002".parse().unwrap(),
            check: "127.0.0.1:41003".parse().unwrap(),
            pass: None,
            person_audience: "urn:registry",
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

        let document = runtime.document(Path::new("/private/run"));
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
                "callers": {"page": {"signIns": [SIGN_IN]}},
                "timeoutSeconds": 1,
            }},
        }))
        .unwrap();
        let mut runtime = SessionRuntime {
            run_id: "00000000000040008000000000000123",
            application_origin: "http://127.0.0.1:4201",
            issuer: "http://127.0.0.1:4202",
            public: listener,
            check: listener,
            pass: None,
            person_audience: "urn:example:person",
            modules: &[],
            scopes: &[],
            functions: Some(&functions),
            review: None,
            function_gateway: None,
        };
        let document = runtime.document(Path::new("/run"));
        assert_eq!(
            document["rateLimits"]["perPerson"],
            json!({"requestsPerMinute": 6000, "burst": 120})
        );
        assert!(document["rateLimits"].get("globalSignIn").is_none());
        runtime.functions = None;
        assert!(runtime
            .document(Path::new("/run"))
            .get("rateLimits")
            .is_none());
    }
}

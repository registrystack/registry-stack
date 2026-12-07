// SPDX-License-Identifier: Apache-2.0
//! Local signer for owner-requested CLI tokens and the run's browser issuer.

use anyhow::{ensure, Context, Result};
use registry_platform_crypto::{
    generate_private_jwk, jws::sign_compact_jws, GeneratedKeyAlgorithm, LocalJwkSigner, PrivateJwk,
    PublicJwk,
};
use serde_json::{json, Value};
use std::path::Path;
use zeroize::Zeroizing;

use super::{
    clock,
    plan::{self, Product, TestPerson},
    write_private, RunInput,
};

/// How long a token the local issuer signs stays valid.
pub(super) const TOKEN_LIFETIME_SECONDS: u64 = 3600;
/// Browser sessions need enough time to complete a bounded preview journey.
pub(super) const BROWSER_TOKEN_LIFETIME_SECONDS: u64 = 3600;

#[derive(Clone, Copy)]
enum BrowserAlias<'a> {
    Application(&'a str),
    Preview(&'a str),
}

impl<'a> BrowserAlias<'a> {
    fn value(self) -> &'a str {
        match self {
            Self::Application(alias) | Self::Preview(alias) => alias,
        }
    }
}

/// When a token issued at `now` expires: one lifetime later, or with the run
/// if that comes first.
pub(super) fn token_expiry(run_expires: u64, now: u64) -> u64 {
    run_expires.min(now.saturating_add(TOKEN_LIFETIME_SECONDS))
}

/// The identity-only preview client is never a product requester.
pub(super) fn preview_identity_client(run_id: &str) -> String {
    format!("rstack-preview-identity:{run_id}")
}

fn is_identity_claim(name: &str, authority_principal: Option<&str>) -> bool {
    name == "registry_actor_kind" || authority_principal.is_some_and(|principal| principal == name)
}

pub(super) struct Issuer {
    signer: LocalJwkSigner,
    public_key: PublicJwk,
    public_jwks: Value,
    runtime: tokio::runtime::Runtime,
}

impl Issuer {
    pub(super) fn create(root: &Path) -> Result<Self> {
        let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256)?;
        let encoded = super::bindings::encode_private_jwk(&key)?;
        write_private(&root.join("issuer-key"), &encoded)?;
        write_private(
            &root.join("jwks"),
            &serde_json::to_vec(&json!({
                "keys": [key.public()]
            }))?,
        )?;
        Self::from_key(key)
    }

    pub(super) fn load(root: &Path) -> Result<Self> {
        let encoded = Zeroizing::new(plan::read(&root.join("issuer-key"), 16 * 1024)?);
        let text = std::str::from_utf8(&encoded).context("invalid local issuer key encoding")?;
        let key =
            PrivateJwk::parse(text).map_err(|_| anyhow::anyhow!("invalid local issuer key"))?;
        Self::from_key(key)
    }

    fn from_key(key: PrivateJwk) -> Result<Self> {
        let public_key = key.public();
        let public_jwks = json!({"keys": [&public_key]});
        Ok(Self {
            signer: LocalJwkSigner::new(key)?,
            public_key,
            public_jwks,
            runtime: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?,
        })
    }

    pub(super) fn public_key(&self) -> &PublicJwk {
        &self.public_key
    }

    pub(super) fn public_jwks(&self) -> Value {
        self.public_jwks.clone()
    }

    pub(super) fn functions_token(
        &self,
        issuer: &str,
        audience: &str,
        client: &str,
        scopes: &std::collections::BTreeSet<String>,
        run_expires: u64,
    ) -> Result<Zeroizing<String>> {
        self.runtime.block_on(self.sign_functions_access(
            issuer,
            audience,
            client,
            scopes,
            run_expires,
        ))
    }

    pub(super) async fn sign_functions_access(
        &self,
        issuer: &str,
        audience: &str,
        client: &str,
        scopes: &std::collections::BTreeSet<String>,
        run_expires: u64,
    ) -> Result<Zeroizing<String>> {
        let now = clock()?;
        let exp = run_expires.min(now.saturating_add(300));
        ensure!(exp > now, "the development run has expired");
        let claims = json!({
            "iss": issuer, "aud": audience, "sub": client, "client_id": client,
            "scope": scopes.iter().map(String::as_str).collect::<Vec<_>>().join(" "),
            "registry_actor_kind": "service", "registry_posture": registry_platform_config::DEVELOPMENT,
            "iat": now, "exp": exp, "jti": uuid::Uuid::new_v4(),
        });
        let token = sign_compact_jws(
            serde_json::Map::from_iter([("typ".into(), json!("at+jwt"))]),
            &serde_json::to_vec(&claims)?,
            &self.signer,
        )
        .await?;
        Ok(Zeroizing::new(token))
    }

    pub(super) fn token(
        &self,
        input: &RunInput,
        person: &TestPerson,
        product: Product,
        expires: u64,
    ) -> Result<Zeroizing<String>> {
        self.runtime
            .block_on(self.sign(input, person, product, expires))
    }

    pub(super) fn token_for_project(
        &self,
        input: &RunInput,
        person: &TestPerson,
        entry: &super::plan::ProductPlan,
        expires: u64,
    ) -> Result<Zeroizing<String>> {
        let grant = person
            .grant_for(entry)
            .context("the test person has no grant for this project")?;
        self.runtime.block_on(self.sign_access(
            input,
            person,
            entry,
            &person.client,
            &grant.scopes,
            expires,
            TOKEN_LIFETIME_SECONDS,
            None,
        ))
    }

    pub(super) fn startup_token(
        &self,
        input: &RunInput,
        person: &TestPerson,
        product: Product,
    ) -> Result<Zeroizing<String>> {
        // Ready runs get their expiry after startup. A token issued now with
        // at most the requested run lifetime cannot extend past that expiry.
        self.runtime.block_on(self.sign_access(
            input,
            person,
            input.plan.product(product),
            &person.client,
            &person.grants[&product].scopes,
            u64::MAX,
            input.ttl_seconds.min(300),
            None,
        ))
    }

    pub(super) async fn sign(
        &self,
        input: &RunInput,
        person: &TestPerson,
        product: Product,
        expires: u64,
    ) -> Result<Zeroizing<String>> {
        self.sign_access(
            input,
            person,
            input.plan.product(product),
            &person.client,
            &person.grants[&product].scopes,
            expires,
            TOKEN_LIFETIME_SECONDS,
            None,
        )
        .await
    }

    pub(super) async fn sign_client_access(
        &self,
        input: &RunInput,
        person: &TestPerson,
        entry: &super::plan::ProductPlan,
        requested_scopes: &[String],
        expires: u64,
        lifetime: u64,
    ) -> Result<Zeroizing<String>> {
        self.sign_access(
            input,
            person,
            entry,
            &person.client,
            requested_scopes,
            expires,
            lifetime,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn sign_exchanged(
        &self,
        input: &RunInput,
        product: Product,
        subject: &str,
        subject_claims: &serde_json::Map<String, Value>,
        client_id: &str,
        grant: &plan::Grant,
        requested_scopes: &[String],
        expires: u64,
    ) -> Result<Zeroizing<String>> {
        let now = clock()?;
        ensure!(expires > now, "the exchanged token lifetime has expired");
        let granted: std::collections::BTreeSet<_> = grant.scopes.iter().collect();
        ensure!(
            !requested_scopes.is_empty()
                && requested_scopes.iter().all(|scope| granted.contains(scope)),
            "requested scope is not granted to the client"
        );
        let scopes = requested_scopes
            .iter()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>();
        let scope_value = scopes.into_iter().collect::<Vec<_>>().join(" ");
        let authority_principal = match product {
            Product::Breg => Some(
                input
                    .breg_authority
                    .as_ref()
                    .expect("BReg authority")
                    .principal
                    .as_str(),
            )
            .filter(|principal| *principal != "sub"),
            Product::Casework => Some(input.casework_principals[&grant.profile].as_str())
                .filter(|principal| *principal != "sub"),
            _ => None,
        };
        let mut claims = serde_json::Map::new();
        for (name, value) in &grant.claims {
            if is_identity_claim(name, authority_principal) {
                continue;
            }
            claims.insert(name.clone(), value.clone());
        }
        for (name, value) in subject_claims {
            if is_identity_claim(name, authority_principal) {
                claims.insert(name.clone(), value.clone());
            }
        }
        if let Some(principal) = authority_principal {
            claims
                .entry(principal.to_owned())
                .or_insert_with(|| json!(subject));
        }
        if product == Product::Evidence && input.authored_digests.is_none() {
            claims.insert("evidence_tags".to_owned(), json!([grant.profile]));
            claims
                .entry("registry_actor_kind".to_owned())
                .or_insert_with(|| json!("service"));
        }
        claims.extend([
            ("iss".to_owned(), json!(input.plan.issuer)),
            (
                "aud".to_owned(),
                json!(input.plan.product(product).audience),
            ),
            ("sub".to_owned(), json!(subject)),
            ("client_id".to_owned(), json!(client_id)),
            ("scope".to_owned(), json!(scope_value)),
            ("iat".to_owned(), json!(now)),
            ("exp".to_owned(), json!(expires)),
            ("jti".to_owned(), json!(uuid::Uuid::new_v4())),
            (
                "registry_assertion_issuer".to_owned(),
                json!(input.plan.issuer),
            ),
            (
                "registry_posture".to_owned(),
                json!(registry_platform_config::DEVELOPMENT),
            ),
        ]);
        let header = json!({"typ": "at+jwt"});
        let bytes = serde_json::to_vec(&Value::Object(claims))?;
        let token = sign_compact_jws(
            header.as_object().expect("header object").clone(),
            &bytes,
            &self.signer,
        )
        .await?;
        Ok(Zeroizing::new(token))
    }

    #[cfg(test)]
    pub(super) fn browser_access_token(
        &self,
        input: &RunInput,
        alias: &str,
        product: Product,
        client_id: &str,
        scopes: &[String],
        run_expires: u64,
    ) -> Result<Zeroizing<String>> {
        self.runtime.block_on(self.sign_browser_access(
            input,
            alias,
            product,
            client_id,
            scopes,
            run_expires,
        ))
    }

    pub(super) async fn sign_browser_access(
        &self,
        input: &RunInput,
        alias: &str,
        product: Product,
        client_id: &str,
        scopes: &[String],
        run_expires: u64,
    ) -> Result<Zeroizing<String>> {
        let person = input
            .plan
            .people
            .get(alias)
            .ok_or_else(|| super::unknown_person(alias, &input.plan.people))?;
        self.sign_access(
            input,
            person,
            input.plan.product(product),
            client_id,
            scopes,
            run_expires,
            BROWSER_TOKEN_LIFETIME_SECONDS,
            Some(BrowserAlias::Application(alias)),
        )
        .await
    }

    #[cfg(test)]
    pub(super) fn preview_browser_access_token(
        &self,
        input: &RunInput,
        alias: &str,
        product_key: &str,
        scopes: &[String],
        run_expires: u64,
    ) -> Result<Zeroizing<String>> {
        self.runtime.block_on(self.sign_preview_browser_access(
            input,
            alias,
            product_key,
            scopes,
            run_expires,
        ))
    }

    pub(super) async fn sign_preview_browser_access(
        &self,
        input: &RunInput,
        alias: &str,
        product_key: &str,
        scopes: &[String],
        run_expires: u64,
    ) -> Result<Zeroizing<String>> {
        let person = input
            .plan
            .people
            .get(alias)
            .ok_or_else(|| super::unknown_person(alias, &input.plan.people))?;
        let entry = input
            .plan
            .entry(product_key)
            .context("the preview product is not in the run plan")?;
        if person.grant_for(entry).is_some() {
            self.sign_access(
                input,
                person,
                entry,
                &person.client,
                scopes,
                run_expires,
                BROWSER_TOKEN_LIFETIME_SECONDS,
                Some(BrowserAlias::Preview(alias)),
            )
            .await
        } else {
            self.sign_preview_identity_access(input, person, entry, alias, scopes, run_expires)
                .await
        }
    }

    async fn sign_preview_identity_access(
        &self,
        input: &RunInput,
        person: &TestPerson,
        entry: &super::plan::ProductPlan,
        alias: &str,
        requested_scopes: &[String],
        run_expires: u64,
    ) -> Result<Zeroizing<String>> {
        ensure!(
            requested_scopes.is_empty(),
            "a preview identity without a product grant cannot receive scopes"
        );
        let now = clock()?;
        let expires = run_expires.min(now.saturating_add(BROWSER_TOKEN_LIFETIME_SECONDS));
        ensure!(expires > now, "the development run has expired");
        let claims = json!({
            "iss": input.plan.issuer,
            "aud": entry.audience,
            "sub": person.subject,
            "client_id": preview_identity_client(&input.run_id),
            "scope": "",
            "registry_principal": person.subject,
            "registry_scopes": "",
            "name": person.display_name.as_deref().unwrap_or(alias),
            "rstack_dev_actor": alias,
            "iat": now,
            "exp": expires,
            "jti": uuid::Uuid::new_v4(),
            "registry_posture": registry_platform_config::DEVELOPMENT,
        });
        let token = sign_compact_jws(
            serde_json::Map::from_iter([("typ".into(), json!("at+jwt"))]),
            &serde_json::to_vec(&claims)?,
            &self.signer,
        )
        .await?;
        Ok(Zeroizing::new(token))
    }

    #[allow(clippy::too_many_arguments)]
    async fn sign_access(
        &self,
        input: &RunInput,
        person: &TestPerson,
        entry: &super::plan::ProductPlan,
        client_id: &str,
        requested_scopes: &[String],
        run_expires: u64,
        lifetime: u64,
        browser_alias: Option<BrowserAlias<'_>>,
    ) -> Result<Zeroizing<String>> {
        let now = clock()?;
        let expires = run_expires.min(now.saturating_add(lifetime));
        ensure!(expires > now, "the development run has expired");
        let plan = &input.plan;
        let product = entry.product;
        let grant = person
            .grant_for(entry)
            .context("the test person has no grant for this project")?;
        let mut claims = grant.claims.clone();
        if browser_alias.is_some() {
            let principal = match product {
                Product::Breg => Some(
                    &input
                        .breg_authority_for(entry)
                        .expect("BReg authority")
                        .principal,
                ),
                Product::Casework => Some(&input.casework_principals[&grant.profile]),
                _ => None,
            };
            ensure!(
                !principal.is_some_and(|principal| {
                    matches!(principal.as_str(), "name" | "registry_scopes")
                }) && !claims.contains_key("name")
                    && !claims.contains_key("registry_scopes"),
                "browser issuer reserves name for presentation and registry_scopes for host scopes"
            );
            if matches!(browser_alias, Some(BrowserAlias::Preview(_))) {
                ensure!(
                    principal.is_none_or(|principal| principal != "rstack_dev_actor")
                        && !claims.contains_key("rstack_dev_actor"),
                    "preview browser issuer reserves rstack_dev_actor for the selected alias"
                );
            }
        }
        let granted: std::collections::BTreeSet<_> = grant.scopes.iter().collect();
        ensure!(
            requested_scopes.iter().all(|scope| granted.contains(scope)),
            "requested scope is not granted to the test person"
        );
        let scopes = requested_scopes
            .iter()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>();
        let scope_value = scopes.into_iter().collect::<Vec<_>>().join(" ");
        let audience = json!(entry.audience);
        if product == Product::Breg {
            let authority = input.breg_authority_for(entry).expect("BReg authority");
            claims.insert(authority.principal.clone(), json!(person.subject));
        }
        if product == Product::Casework {
            let principal = &input.casework_principals[&grant.profile];
            if principal != "sub" {
                claims.insert(principal.clone(), json!(person.subject));
            }
        }
        if product == Product::Evidence && input.authored_digests.is_none() {
            claims.insert("evidence_tags".to_owned(), json!([grant.profile]));
            // Evidence requires every token to name its kind of caller. A test
            // person is a service caller unless the grant's claims say otherwise.
            claims
                .entry("registry_actor_kind".to_owned())
                .or_insert_with(|| json!("service"));
        }
        if let Some(browser_alias) = browser_alias {
            let alias = browser_alias.value();
            claims.insert("registry_principal".to_owned(), json!(person.subject));
            claims.insert("registry_scopes".to_owned(), json!(&scope_value));
            claims.insert(
                "name".to_owned(),
                json!(person.display_name.as_deref().unwrap_or(alias)),
            );
            if matches!(browser_alias, BrowserAlias::Preview(_)) {
                claims.insert("rstack_dev_actor".to_owned(), json!(alias));
            }
        }
        claims.extend([
            ("iss".to_owned(), json!(plan.issuer)),
            ("aud".to_owned(), audience),
            ("sub".to_owned(), json!(person.subject)),
            ("client_id".to_owned(), json!(client_id)),
            ("scope".to_owned(), json!(scope_value)),
            ("iat".to_owned(), json!(now)),
            ("exp".to_owned(), json!(expires)),
            ("jti".to_owned(), json!(uuid::Uuid::new_v4())),
            (
                "registry_posture".to_owned(),
                json!(registry_platform_config::DEVELOPMENT),
            ),
        ]);
        let header = json!({"typ": "at+jwt"});
        let bytes = serde_json::to_vec(&Value::Object(claims))?;
        let token = sign_compact_jws(
            header.as_object().expect("header object").clone(),
            &bytes,
            &self.signer,
        )
        .await?;
        Ok(Zeroizing::new(token))
    }

    #[cfg(test)]
    pub(super) fn id_token(
        &self,
        issuer: &str,
        client_id: &str,
        subject: &str,
        nonce: &str,
        run_expires: u64,
    ) -> Result<Zeroizing<String>> {
        self.runtime
            .block_on(self.sign_id_token(issuer, client_id, subject, nonce, run_expires))
    }

    pub(super) async fn sign_id_token(
        &self,
        issuer: &str,
        client_id: &str,
        subject: &str,
        nonce: &str,
        run_expires: u64,
    ) -> Result<Zeroizing<String>> {
        self.sign_browser_id_token(issuer, client_id, subject, nonce, None, run_expires)
            .await
    }

    #[cfg(test)]
    pub(super) fn preview_id_token(
        &self,
        issuer: &str,
        client_id: &str,
        subject: &str,
        nonce: &str,
        alias: &str,
        run_expires: u64,
    ) -> Result<Zeroizing<String>> {
        self.runtime.block_on(self.sign_preview_id_token(
            issuer,
            client_id,
            subject,
            nonce,
            alias,
            run_expires,
        ))
    }

    pub(super) async fn sign_preview_id_token(
        &self,
        issuer: &str,
        client_id: &str,
        subject: &str,
        nonce: &str,
        alias: &str,
        run_expires: u64,
    ) -> Result<Zeroizing<String>> {
        self.sign_browser_id_token(issuer, client_id, subject, nonce, Some(alias), run_expires)
            .await
    }

    async fn sign_browser_id_token(
        &self,
        issuer: &str,
        client_id: &str,
        subject: &str,
        nonce: &str,
        preview_alias: Option<&str>,
        run_expires: u64,
    ) -> Result<Zeroizing<String>> {
        let now = clock()?;
        let expires = run_expires.min(now.saturating_add(BROWSER_TOKEN_LIFETIME_SECONDS));
        ensure!(expires > now, "the development run has expired");
        let mut claims = json!({
            "iss": issuer,
            "aud": client_id,
            "sub": subject,
            "nonce": nonce,
            "iat": now,
            "exp": expires,
            "registry_posture": registry_platform_config::DEVELOPMENT,
        });
        if let Some(alias) = preview_alias {
            claims["rstack_dev_actor"] = json!(alias);
        }
        let header = json!({"typ": "JWT"});
        let token = sign_compact_jws(
            header.as_object().expect("header object").clone(),
            &serde_json::to_vec(&claims)?,
            &self.signer,
        )
        .await?;
        Ok(Zeroizing::new(token))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;

    fn payload(token: &str) -> Value {
        let encoded = token.split('.').nth(1).expect("JWT payload");
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(encoded).unwrap()).unwrap()
    }

    fn browser_input() -> RunInput {
        serde_json::from_value(json!({
            "run_id": "0123456789abcdef0123456789abcdef",
            "project": "/project",
            "ttl_seconds": 1800,
            "plan": {
                "issuer": "http://127.0.0.1:45678",
                "products": [{"product": "breg", "project": ".", "audience": "registry-service"}],
                "people": {"person": {
                    "subject": "subject-1", "client": "cli-client",
                    "grants": {"breg": {"profile": "viewer", "scopes": ["registry.read"],
                        "claims": {"registry_actor_kind": "human", "role": "viewer"}}
                }}},
                "journeyFile": "dev-journeys.yaml"
            },
            "schema_people": [],
            "breg_authority": {"principal": "registry_principal", "purpose": false,
                "requires_postgis": false, "encrypts_fields": false, "named_clients": []},
            "casework_principals": {}, "binaries": {}
        }))
        .unwrap()
    }

    #[test]
    fn legacy_evidence_snapshots_keep_the_profile_tag_selected_by_the_signer() {
        let scratch = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(scratch.path()).unwrap();
        let mut input = browser_input();
        input.plan.products[0].product = Product::Evidence;
        let person = input.plan.people.get_mut("person").unwrap();
        let mut grant = person.grants.remove(&Product::Breg).unwrap();
        grant
            .claims
            .insert("evidence_tags".to_owned(), json!(["other"]));
        person.grants.insert(Product::Evidence, grant);
        let token = issuer
            .token(
                &input,
                &input.plan.people["person"],
                Product::Evidence,
                clock().unwrap() + 300,
            )
            .unwrap();
        assert_eq!(payload(&token)["evidence_tags"], json!(["viewer"]));
    }

    #[test]
    fn startup_tokens_fit_even_the_shortest_run() {
        let root = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(root.path()).unwrap();
        let mut input = browser_input();
        let (alias, _) = input.plan.people.iter().next().unwrap();
        let alias = alias.clone();
        for (ttl, lifetime) in [(1, 1), (900, 300)] {
            input.ttl_seconds = ttl;
            let person = &input.plan.people[&alias];
            let product = *person.grants.keys().next().unwrap();
            let token = issuer.startup_token(&input, person, product).unwrap();
            let claims = payload(&token);
            assert_eq!(
                claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(),
                lifetime
            );
        }
    }

    #[test]
    fn a_token_expires_one_hour_after_issue_or_with_the_run() {
        assert_eq!(token_expiry(10_000, 1_000), 4_600);
        assert_eq!(token_expiry(1_600, 1_000), 1_600);
    }

    #[test]
    fn browser_access_token_uses_declared_client_and_one_resource() {
        let scratch = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(scratch.path()).unwrap();
        let input = browser_input();
        let token = issuer
            .browser_access_token(
                &input,
                "person",
                Product::Breg,
                "browser-client",
                &["registry.read".to_owned()],
                clock().unwrap() + 1800,
            )
            .unwrap();
        let claims = payload(&token);
        assert_eq!(claims["iss"], "http://127.0.0.1:45678");
        assert_eq!(claims["aud"], "registry-service");
        assert_eq!(claims["client_id"], "browser-client");
        assert_eq!(claims["registry_principal"], "subject-1");
        assert_eq!(claims["name"], "person");
        assert_eq!(claims["scope"], "registry.read");
        assert_eq!(claims["registry_scopes"], "registry.read");
        assert_eq!(claims["registry_posture"], "development");
        let cli = issuer
            .token(
                &input,
                &input.plan.people["person"],
                Product::Breg,
                clock().unwrap() + TOKEN_LIFETIME_SECONDS,
            )
            .unwrap();
        let cli_claims = payload(&cli);
        assert!(cli_claims.get("registry_scopes").is_none());
        assert_eq!(cli_claims["registry_posture"], "development");
    }

    #[test]
    fn preview_browser_tokens_use_the_exact_grant_or_an_empty_identity() {
        let scratch = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(scratch.path()).unwrap();
        let mut input = browser_input();
        let businesses = registry_platform_yaml::LocalId::new("businesses").unwrap();
        input.plan.products[0].id = Some(businesses.clone());
        let grant = input
            .plan
            .people
            .get_mut("person")
            .unwrap()
            .grants
            .remove(&Product::Breg)
            .unwrap();
        input
            .plan
            .people
            .get_mut("person")
            .unwrap()
            .project_grants
            .insert(businesses.clone(), grant);
        input
            .breg_projects
            .insert(businesses, input.breg_authority.take().unwrap());
        let workflow = registry_platform_yaml::LocalId::new("permit-flow").unwrap();
        input.plan.products.push(plan::ProductPlan {
            id: Some(workflow),
            product: Product::Coordinator,
            project: "coordinator".into(),
            audience: "coordinator-service".to_owned(),
        });
        let expires = clock().unwrap() + 1800;
        let access = issuer
            .preview_browser_access_token(
                &input,
                "person",
                "businesses",
                &["registry.read".to_owned()],
                expires,
            )
            .unwrap();
        let claims = payload(&access);
        assert_eq!(claims["aud"], "registry-service");
        assert_eq!(claims["client_id"], "cli-client");
        assert_eq!(claims["rstack_dev_actor"], "person");
        assert_eq!(claims["registry_actor_kind"], "human");
        assert_eq!(claims["role"], "viewer");

        let empty = issuer
            .preview_browser_access_token(&input, "person", "permit-flow", &[], expires)
            .unwrap();
        let claims = payload(&empty);
        assert_eq!(claims["aud"], "coordinator-service");
        assert_eq!(
            claims["client_id"],
            format!("rstack-preview-identity:{}", input.run_id)
        );
        assert_eq!(claims["sub"], "subject-1");
        assert_eq!(claims["registry_principal"], "subject-1");
        assert_eq!(claims["rstack_dev_actor"], "person");
        assert_eq!(claims["scope"], "");
        assert_eq!(claims["registry_scopes"], "");
        assert_eq!(claims["registry_posture"], "development");
        assert!(claims.get("registry_actor_kind").is_none());
        assert!(claims.get("role").is_none());

        let identity = issuer
            .preview_id_token(
                &input.plan.issuer,
                "browser-client",
                "subject-1",
                "nonce-1",
                "person",
                expires,
            )
            .unwrap();
        let claims = payload(&identity);
        assert_eq!(claims["aud"], "browser-client");
        assert_eq!(claims["rstack_dev_actor"], "person");
    }

    #[test]
    fn a_scope_free_breg_requester_is_distinct_from_the_sign_in_only_client() {
        let scratch = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(scratch.path()).unwrap();
        let mut input = browser_input();
        let former_preview_client = super::super::session_run::CLIENT;
        let officer = input.plan.people.get_mut("person").unwrap();
        officer.client = former_preview_client.to_owned();
        officer
            .grants
            .get_mut(&Product::Breg)
            .unwrap()
            .scopes
            .clear();
        input.plan.people.insert(
            "administrator".to_owned(),
            TestPerson {
                subject: "administrator-subject".to_owned(),
                display_name: None,
                client: "casework-administrator".to_owned(),
                client_credentials: false,
                grants: Default::default(),
                project_grants: Default::default(),
            },
        );
        let expires = clock().unwrap() + TOKEN_LIFETIME_SECONDS;
        let granted = issuer
            .preview_browser_access_token(&input, "person", "breg", &[], expires)
            .unwrap();
        let sign_in_only = issuer
            .preview_browser_access_token(&input, "administrator", "breg", &[], expires)
            .unwrap();
        let granted = payload(&granted);
        let sign_in_only = payload(&sign_in_only);
        assert_eq!(granted["aud"], sign_in_only["aud"]);
        assert_eq!(granted["scope"], "");
        assert_eq!(sign_in_only["scope"], "");
        assert_eq!(granted["client_id"], former_preview_client);
        assert_ne!(sign_in_only["client_id"], granted["client_id"]);
    }

    #[test]
    fn startup_tokens_carry_the_development_posture_mark() {
        let root = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(root.path()).unwrap();
        let input = browser_input();
        let person = &input.plan.people["person"];
        let token = issuer.startup_token(&input, person, Product::Breg).unwrap();
        assert_eq!(payload(&token)["registry_posture"], "development");
    }

    #[test]
    fn browser_host_claims_cannot_be_the_breg_principal() {
        let scratch = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(scratch.path()).unwrap();
        for principal in ["name", "registry_scopes"] {
            let mut input = browser_input();
            input.breg_authority.as_mut().unwrap().principal = principal.to_owned();
            let error = issuer
                .browser_access_token(
                    &input,
                    "person",
                    Product::Breg,
                    "browser-client",
                    &["registry.read".to_owned()],
                    clock().unwrap() + 1800,
                )
                .unwrap_err();

            assert_eq!(
                error.to_string(),
                "browser issuer reserves name for presentation and registry_scopes for host scopes"
            );
        }
    }

    #[test]
    fn browser_host_claims_cannot_be_the_casework_principal() {
        let scratch = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(scratch.path()).unwrap();
        for principal in ["name", "registry_scopes"] {
            let mut input = browser_input();
            input.plan.products.push(plan::ProductPlan {
                id: None,
                product: Product::Casework,
                project: ".".into(),
                audience: "casework-service".to_owned(),
            });
            input.plan.people.get_mut("person").unwrap().grants.insert(
                Product::Casework,
                plan::Grant {
                    breg_role: None,
                    additional_profiles: Vec::new(),
                    profile: "viewer".to_owned(),
                    scopes: vec!["casework.read".to_owned()],
                    claims: serde_json::Map::new(),
                },
            );
            input
                .casework_principals
                .insert("viewer".to_owned(), principal.to_owned());

            let error = issuer
                .browser_access_token(
                    &input,
                    "person",
                    Product::Casework,
                    "browser-client",
                    &["casework.read".to_owned()],
                    clock().unwrap() + 1800,
                )
                .unwrap_err();

            assert_eq!(
                error.to_string(),
                "browser issuer reserves name for presentation and registry_scopes for host scopes"
            );
        }
    }

    #[test]
    fn id_token_binds_client_subject_and_nonce() {
        let scratch = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(scratch.path()).unwrap();
        let input = browser_input();
        let mut nonce_bytes = [0_u8; 32];
        getrandom::fill(&mut nonce_bytes).unwrap();
        let nonce = URL_SAFE_NO_PAD.encode(nonce_bytes);
        let token = issuer
            .id_token(
                &input.plan.issuer,
                "browser-client",
                "subject-1",
                &nonce,
                clock().unwrap() + 1800,
            )
            .unwrap();
        let claims = payload(&token);
        assert_eq!(claims["iss"], input.plan.issuer);
        assert_eq!(claims["aud"], "browser-client");
        assert_eq!(claims["sub"], "subject-1");
        assert_eq!(claims["nonce"], nonce);
        assert_eq!(claims["registry_posture"], "development");
    }

    #[test]
    fn browser_tokens_are_capped_by_run_expiry_and_browser_lifetime() {
        let scratch = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(scratch.path()).unwrap();
        let input = browser_input();
        let near_expiry = clock().unwrap() + 30;
        let access = issuer
            .browser_access_token(
                &input,
                "person",
                Product::Breg,
                "browser-client",
                &["registry.read".to_owned()],
                near_expiry,
            )
            .unwrap();
        let mut nonce_bytes = [0_u8; 32];
        getrandom::fill(&mut nonce_bytes).unwrap();
        let nonce = URL_SAFE_NO_PAD.encode(nonce_bytes);
        let identity = issuer
            .id_token(
                &input.plan.issuer,
                "browser-client",
                "subject-1",
                &nonce,
                near_expiry,
            )
            .unwrap();
        assert_eq!(payload(&access)["exp"], near_expiry);
        assert_eq!(payload(&identity)["exp"], near_expiry);

        let distant_expiry = clock().unwrap() + 7200;
        let access = issuer
            .browser_access_token(
                &input,
                "person",
                Product::Breg,
                "browser-client",
                &["registry.read".to_owned()],
                distant_expiry,
            )
            .unwrap();
        let claims = payload(&access);
        let lifetime = claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap();
        assert_eq!(lifetime, 3600);
    }

    #[test]
    #[should_panic(expected = "BReg authority")]
    fn normal_run_panics_when_breg_authority_is_missing() {
        let scratch = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(scratch.path()).unwrap();
        let mut input = browser_input();
        input.issuer_only = false;
        input.breg_authority = None;
        let _ = issuer.token(
            &input,
            &input.plan.people["person"],
            Product::Breg,
            clock().unwrap() + TOKEN_LIFETIME_SECONDS,
        );
    }

    #[test]
    #[should_panic]
    fn normal_run_panics_when_casework_principal_is_missing() {
        let scratch = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(scratch.path()).unwrap();
        let mut input = browser_input();
        input.issuer_only = false;
        input.plan.products.push(plan::ProductPlan {
            id: None,
            product: Product::Casework,
            project: ".".into(),
            audience: "casework-service".to_owned(),
        });
        input.plan.people.get_mut("person").unwrap().grants.insert(
            Product::Casework,
            plan::Grant {
                breg_role: None,
                additional_profiles: Vec::new(),
                profile: "viewer".to_owned(),
                scopes: vec!["casework.read".to_owned()],
                claims: serde_json::Map::new(),
            },
        );
        let _ = issuer.token(
            &input,
            &input.plan.people["person"],
            Product::Casework,
            clock().unwrap() + TOKEN_LIFETIME_SECONDS,
        );
    }

    #[test]
    fn issuer_only_mode_carries_inspected_breg_and_casework_principals() {
        let scratch = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(scratch.path()).unwrap();
        let mut input = browser_input();
        input.issuer_only = true;
        input.plan.products.push(plan::ProductPlan {
            id: None,
            product: Product::Casework,
            project: ".".into(),
            audience: "casework-service".to_owned(),
        });
        input.plan.people.get_mut("person").unwrap().grants.insert(
            Product::Casework,
            plan::Grant {
                breg_role: None,
                additional_profiles: Vec::new(),
                profile: "viewer".to_owned(),
                scopes: vec!["casework.read".to_owned()],
                claims: serde_json::Map::new(),
            },
        );
        input
            .casework_principals
            .insert("viewer".to_owned(), "casework_principal".to_owned());
        let breg_token = issuer
            .token(
                &input,
                &input.plan.people["person"],
                Product::Breg,
                clock().unwrap() + TOKEN_LIFETIME_SECONDS,
            )
            .unwrap();
        let breg_claims = payload(&breg_token);
        assert_eq!(breg_claims["sub"], "subject-1");
        assert_eq!(breg_claims["registry_principal"], "subject-1");
        let cw_token = issuer
            .token(
                &input,
                &input.plan.people["person"],
                Product::Casework,
                clock().unwrap() + TOKEN_LIFETIME_SECONDS,
            )
            .unwrap();
        let cw_claims = payload(&cw_token);
        assert_eq!(cw_claims["sub"], "subject-1");
        assert_eq!(cw_claims["casework_principal"], "subject-1");
    }

    #[test]
    fn cli_reviewer_tokens_carry_one_scalar_audience_per_product() {
        let scratch = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(scratch.path()).unwrap();
        let mut input = browser_input();
        input.plan.products.push(plan::ProductPlan {
            id: None,
            product: Product::Casework,
            project: ".".into(),
            audience: "urn:dev:casework".to_owned(),
        });
        input.plan.people.get_mut("person").unwrap().grants.insert(
            Product::Casework,
            plan::Grant {
                breg_role: None,
                additional_profiles: Vec::new(),
                profile: "staff".to_owned(),
                scopes: vec!["casework:staff".to_owned()],
                claims: serde_json::Map::new(),
            },
        );
        input
            .casework_principals
            .insert("staff".to_owned(), "sub".to_owned());
        let person = &input.plan.people["person"];
        let breg_token = issuer
            .token(&input, person, Product::Breg, clock().unwrap() + 1800)
            .unwrap();
        let casework_token = issuer
            .token(&input, person, Product::Casework, clock().unwrap() + 1800)
            .unwrap();
        assert_eq!(payload(&breg_token)["aud"], json!("registry-service"));
        assert_eq!(payload(&casework_token)["aud"], json!("urn:dev:casework"));
        assert_eq!(payload(&breg_token)["scope"], json!("registry.read"));
        assert_eq!(payload(&casework_token)["scope"], json!("casework:staff"));
    }
}

#[cfg(test)]
mod function_identity_tests {
    use super::*;
    use registry_platform_crypto::jws::{parse_compact_jws, JwsLimits};
    use registry_platform_crypto::SigningAlgorithm;

    #[test]
    fn functions_tokens_use_the_run_signer_and_one_functions_audience() {
        let root = tempfile::tempdir().unwrap();
        let signer = Issuer::create(root.path()).unwrap();
        let now = clock().unwrap();
        let token = signer
            .functions_token(
                "https://issuer.example",
                "urn:registry:service:permits:functions",
                "permits-functions-caller",
                &std::collections::BTreeSet::from(["function:notify".to_owned()]),
                now + 3600,
            )
            .unwrap();
        let jws = parse_compact_jws(&token, &JwsLimits::default()).unwrap();
        assert_eq!(jws.header()["typ"], "at+jwt");
        let data = jws
            .verify(signer.public_key(), &[SigningAlgorithm::Es256])
            .unwrap();
        let claims: Value = serde_json::from_slice(data).unwrap();
        assert_eq!(claims["aud"], "urn:registry:service:permits:functions");
        assert_eq!(claims["iss"], "https://issuer.example");
        assert_eq!(claims["client_id"], "permits-functions-caller");
        assert_eq!(claims["registry_actor_kind"], "service");
        assert_eq!(claims["scope"], "function:notify");
        assert_eq!(
            claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(),
            300
        );
    }
}

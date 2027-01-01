// SPDX-License-Identifier: Apache-2.0
//! File bytes come from a confirmed StoreDocument version and its installed
//! read authority. A caller-supplied path, URL, handle or digest cannot select
//! a file. No read is performed during preparation, lookup or settlement.
use super::*;
use registry_documents_client::{DocumentsClient, DocumentsClientConfig, DocumentsClientError};
use registry_flow_core::Mapping;
use registry_platform_yaml::Digest;
use zeroize::Zeroizing;

#[derive(Clone, Deserialize, Serialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "HttpFileGrant")
)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct FileGrant {
    role: LocalId,
    operation: String,
    media_type: String,
}

struct Reader {
    client: DocumentsClient,
    token: Arc<dyn TokenProvider>,
    grant: FileGrant,
    step: String,
    destination: String,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Version {
    document: String,
    version: String,
    digest: Digest,
    length: u64,
    media_type: String,
    #[serde(skip_deserializing)]
    proof: String,
}

impl Version {
    pub(super) fn size(&self) -> u64 {
        self.length
    }
}

pub(super) struct Files(BTreeMap<String, Reader>);

impl Files {
    pub(super) fn install(
        config: &Config,
        package: &registry_flow::Package,
        ctx: &Context<'_>,
        limit: usize,
    ) -> Result<Self> {
        let mut readers = BTreeMap::new();
        let mapping = ctx.operation.direct_http().ok_or(Error::Incompatible)?;
        for name in mapping.file_inputs(&ctx.operation.inputs) {
            let grant = config.files.get(name).ok_or(Error::Denied)?;
            let Some(Mapping::From(input)) = ctx.step.inputs.get(name) else {
                return Err(Error::Denied);
            };
            let (step, field) = ctx
                .process
                .direct_source(input)
                .and_then(|p| p.split_once('.'))
                .ok_or(Error::Denied)?;
            let source = ctx.process.steps.get(step).ok_or(Error::Denied)?;
            let op = ctx.plan.operation(source).ok_or(Error::Denied)?;
            let connection = ctx.connections.get(&grant.operation).ok_or(Error::Denied)?;
            require(
                config.protected()
                    && field == "version"
                    && source.reference == grant.operation
                    && step != ctx.step.id
                    && op.activity == Activity::StoreDocument
                    && package.bindings.get(&grant.operation) == Some(&connection.binding)
                    && op.outputs.get(field).is_some_and(|f| {
                        f.basis == Basis::Confirmed && f.kind == registry_flow_core::Type::Reference
                    })
                    && ctx.step.roles.get(grant.role.as_str()) == Some(&format!("{step}.{field}"))
                    && ctx
                        .operation
                        .origins
                        .get(name)
                        .is_some_and(|origin| origin.group == grant.role && origin.field == field)
                    && ctx.operation.inputs[name]
                        .resource
                        .as_ref()
                        .is_some_and(|resource| {
                            resource.source == connection.binding.destination
                                && resource.kind == "file"
                        }),
            )?;
            let client = DocumentsClient::new(
                DocumentsClientConfig::new(connection.endpoint.clone(), ctx.peer)
                    .with_maximum_download_bytes(limit as u64),
            )
            .map_err(|_invalid_documents_connection| Error::Incompatible)?;
            readers.insert(
                name.to_owned(),
                Reader {
                    client,
                    token: connection.token.clone(),
                    grant: grant.clone(),
                    step: step.to_owned(),
                    destination: connection.binding.destination.clone(),
                },
            );
        }
        require(readers.len() == config.files.len())?;
        Ok(Self(readers))
    }

    pub(super) fn versions(
        &self,
        owner: &Direct,
        r: &Invocation,
    ) -> Result<BTreeMap<String, Version>> {
        let mut versions = BTreeMap::new();
        for (name, reader) in &self.0 {
            let role = reader.grant.role.as_str();
            let step = &reader.step;
            let source = &r.protected["steps"][step];
            let evidence = &source["evidence"];
            let trace = &evidence["trace"];
            let occurrence = crate::selection::role_occurrence(r, role, step)
                .map_err(|_unselected_file| Error::Denied)?;
            let key = occurrence
                .effect(
                    &owner.institution,
                    &owner.project,
                    &reader.grant.operation,
                    &reader.destination,
                    "business",
                )
                .map_err(|_invalid_file_release_key| Error::Invalid)?;
            let none = Value::Null;
            let principal = match (r.protected.get("caller"), r.protected.get("producer")) {
                (Some(v), None) => {
                    let _: registry_flow::VerifiedCaller = serde_json::from_value(v.clone())?;
                    v
                }
                (None, Some(v)) => {
                    let _: registry_flow::VerifiedEvent = serde_json::from_value(v.clone())?;
                    v
                }
                // A date started this run, as for the step that stored it.
                (None, None) => &none,
                (Some(_), Some(_)) => return Err(Error::Denied),
            };
            let scope = digest(&(
                "delivery-scope-v2",
                r.run,
                &owner.procedure,
                &r.binding_revision,
                principal,
            ))?;
            let ready = &evidence["receipt"]["ready"];
            let _: registry_flow_delivery::documents::Ready =
                serde_json::from_value(ready.clone())?;
            let mut file: Version = serde_json::from_value(ready.clone())?;
            file.proof = digest(evidence)?;
            if r.protected["roles"][role] != format!("{step}.version")
                || ready["subject"] != scope
                || ready["store"]
                    .as_str()
                    .is_none_or(|d| Digest::new(d).is_err())
                || evidence["receipt"]["application"]
                    .as_str()
                    .is_none_or(str::is_empty)
                || source["operation"] != reader.grant.operation
                || source["operationKey"] != key
                || source["occurrence"] != json!(occurrence)
                || source["procedure"] != owner.procedure
                || !source["acceptance"].is_null()
                || trace["key"] != key
                || trace["scope"] != scope
                || trace["operation"] != reader.grant.operation
                || trace["step"] != *step
                || trace["request"]
                    .as_str()
                    .is_none_or(|d| Digest::new(d).is_err())
                || source["output"]
                    != json!({"status":"ready","version":file.version,"document":file.document})
                || file.media_type != reader.grant.media_type
                || r.call["values"][name] != file.version
                || file.length == 0
            {
                return Err(Error::Denied);
            }
            versions.insert(name.clone(), file);
        }
        Ok(versions)
    }

    pub(super) async fn download(
        &self,
        versions: &BTreeMap<String, Version>,
        name: &str,
        media: &str,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let reader = self.0.get(name).ok_or(Error::Denied)?;
        let file = versions.get(name).ok_or(Error::Denied)?;
        if file.media_type != media {
            return Err(Error::Denied);
        }
        let token = reader.token.bearer_token().await.map_err(crate::no_token)?;
        let content = reader
            .client
            .download_content(&token, &file.document, &file.version, &file.digest)
            .await
            .map_err(unreadable)?
            .value;
        let bytes = Zeroizing::new(content.bytes);
        if content.media_type != media || bytes.len() as u64 != file.length {
            return Err(Error::Invalid);
        }
        Ok(bytes)
    }
}

/// Only a problem with a code of the Document Store is its own word. Any other
/// answer can come from something in front of it, so the read goes again.
pub(crate) fn unreadable(error: DocumentsClientError) -> Error {
    match error {
        DocumentsClientError::Problem {
            status: 408 | 429 | 500..=599,
            ..
        }
        | DocumentsClientError::Transport { .. } => Error::Unavailable,
        DocumentsClientError::Protocol { status, .. } => crate::foreign_answer(status),
        DocumentsClientError::Problem { status: 401, .. } => Error::Unauthenticated,
        DocumentsClientError::Problem { .. } | DocumentsClientError::DevelopmentPeer => {
            Error::Denied
        }
        _ => Error::Invalid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::external::tests::network::{listener, root, serve, tls, Credential, LOCAL};
    use tokio::time::timeout;
    use uuid::Uuid;

    #[tokio::test]
    #[ignore = "requires disposable TLS fixture"]
    async fn private_download_is_versioned_authenticated_and_checks_the_bytes() {
        let listener = listener(LOCAL).await;
        let endpoint = Url::parse(&format!("https://{}", listener.local_addr().unwrap())).unwrap();
        let ca = std::fs::read(root().join("ca.pem")).unwrap();
        let client = DocumentsClient::new(
            DocumentsClientConfig::new(endpoint, PeerPolicy::RefuseDevelopmentPeer)
                .with_maximum_download_bytes(1024)
                .with_trusted_root_certificates(ca),
        )
        .unwrap();
        let mime = "application/pdf";
        let reader = Reader {
            client,
            token: Arc::new(Credential::default()),
            grant: serde_json::from_value(
                json!({"role":"attachment","operation":"store.document","mediaType":mime}),
            )
            .unwrap(),
            step: "store".into(),
            destination: "store.archive".into(),
        };
        let files = Files([("file".into(), reader)].into());
        let document = Uuid::new_v4().to_string();
        let version = Uuid::new_v4().to_string();
        let path = format!("/v1/documents/{document}/versions/{version}/content");
        let expected = Version {
            document,
            version,
            digest: Digest::new(sha256_uri(b"test")).unwrap(),
            length: 4,
            media_type: mime.into(),
            proof: sha256_uri(b"synthetic release"),
        };
        let versions = [("file".into(), expected)].into();
        assert!(matches!(
            files.download(&versions, "file", "text/plain").await,
            Err(Error::Denied)
        ));
        // Bytes with another digest can come from something in front of the
        // owner, so the read goes again.
        for (content, kind) in [("test", mime), ("diff", mime), ("test", "text/plain")] {
            let response = format!("HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\ntraceparent: 00-11111111111111111111111111111111-2222222222222222-01\r\nContent-Length: 4\r\nConnection: close\r\n\r\n{content}");
            let peer = async {
                let (stream, _) = listener.accept().await.unwrap();
                serve(tls().accept(stream).await.unwrap(), Some(&response)).await
            };
            let (result, packet) = tokio::join!(
                files.download(&versions, "file", mime),
                timeout(Duration::from_secs(4), peer),
            );
            let packet = packet.unwrap();
            packet.request("GET", &path);
            assert!(packet.header("authorization") == Some("Bearer synthetic-one"));
            if content == "test" && kind == mime {
                assert!(result.unwrap().as_slice() == b"test");
            } else if content == "diff" {
                assert!(matches!(result, Err(Error::Unavailable)));
            } else {
                assert!(matches!(result, Err(Error::Invalid)));
            }
        }
        assert!(timeout(Duration::from_millis(25), listener.accept())
            .await
            .is_err());
    }
}

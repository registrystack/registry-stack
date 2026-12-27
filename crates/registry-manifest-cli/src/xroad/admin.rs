// SPDX-License-Identifier: Apache-2.0
//! Only the operator-supplied admin origin may receive the API key.
//! Ignore Location, upstream diagnostics and links in the response body.
use super::{https, match_value, refuse, sha256_uri, write_failure, Result};
use clap::ArgMatches;
use registry_platform_canonical_json::parse_json_strict;
use registry_platform_config::{validate_secret_root, SecretProvider, SecretResolver};
use reqwest::{
    blocking::Client,
    header::{HeaderValue, AUTHORIZATION, CONTENT_TYPE},
    Certificate, StatusCode,
};
use serde_json::Value;
use std::{io::Read, path::Path, time::Duration};
use zeroize::Zeroizing;

const MAX_RESPONSE: u64 = 4 * 1024 * 1024;

pub(super) struct Admin {
    client: Client,
    pub origin: String,
    pub trust: String,
    authorization: HeaderValue,
}

fn file_reference(file: &str) -> Result<(SecretResolver, String)> {
    let invalid = || {
        refuse("Keep the API key and CA in trusted local directories, owned by you or root and not writable by group or others. Live commands require Unix file permissions.")
    };
    let path = std::path::absolute(Path::new(file)).map_err(|_| invalid())?;
    let parent = path.parent().ok_or_else(invalid)?;
    validate_secret_root(parent).map_err(|_| invalid())?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(invalid)?;
    let resolver = SecretResolver::new([SecretProvider::File], parent).map_err(|_| invalid())?;
    Ok((resolver, format!("secret:file/{name}")))
}

fn authorization(file: &str) -> Result<HeaderValue> {
    let invalid = || {
        refuse("Use a protected local API key file containing one token, readable only by its owner (mode 0600).")
    };
    let (resolver, reference) = file_reference(file)?;
    let key = resolver.resolve(&reference).map_err(|_| invalid())?;
    let bytes = key.expose_secret();
    let raw = bytes
        .strip_suffix(b"\r\n")
        .or_else(|| bytes.strip_suffix(b"\n"))
        .unwrap_or(bytes);
    if raw.is_empty() || raw.len() > 4096 || !raw.iter().all(u8::is_ascii_graphic) {
        return Err(invalid());
    }
    let mut header = Zeroizing::new(b"X-Road-ApiKey token=".to_vec());
    header.extend_from_slice(raw);
    let mut value = HeaderValue::from_bytes(&header).map_err(|_| invalid())?;
    value.set_sensitive(true);
    Ok(value)
}

impl Admin {
    pub fn connect(args: &ArgMatches) -> Result<Self> {
        let url = https(match_value(args, "admin-url")?)?;
        if url.path() != "/" {
            return Err(refuse(
                "Use the HTTPS admin origin only, without /api/v1 or another path.",
            ));
        }
        // It offers the hybrid group X25519MLKEM768 first, as the platform
        // provider does. Cargo.toml says why this program does not use that one.
        #[expect(
            clippy::disallowed_methods,
            reason = "this program keeps out the FIPS module of the shared provider"
        )]
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .map_err(|_| refuse("Report a defect: the TLS provider could not be selected."))?;
        let mut builder = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(20));
        let trust = if let Some(file) = args.get_one::<String>("ca-file") {
            let (resolver, reference) = file_reference(file)?;
            let invalid = || {
                refuse("Supply a trusted PEM CA bundle up to 64 KiB without private keys or group or other write access.")
            };
            let ca = resolver
                .resolve_public_document(&reference)
                .map_err(|_| invalid())?;
            let bytes = ca.expose_secret();
            let certs = Certificate::from_pem_bundle(bytes).map_err(|_| invalid())?;
            if certs.is_empty() {
                return Err(invalid());
            }
            builder = builder.tls_built_in_root_certs(false);
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
            sha256_uri(bytes)
        } else {
            "default-roots".to_owned()
        };
        let client = builder
            .build()
            .map_err(|_| refuse("Cannot initialize HTTPS. Verify the admin CA bundle."))?;
        Ok(Self {
            client,
            origin: url.origin().ascii_serialization(),
            trust,
            authorization: authorization(match_value(args, "api-key-file")?)?,
        })
    }

    pub fn list(&self, path: &str) -> Result<Vec<Value>> {
        let response = self
            .client
            .get(format!("{}{path}", self.origin))
            .header(AUTHORIZATION, self.authorization.clone())
            .send()
            .map_err(|_| {
                refuse(
                    "Cannot read the Connector. Check the admin origin, certificate and timeout.",
                )
            })?;
        let status = response.status();
        if status != StatusCode::OK {
            return Err(refuse(&format!(
                "Connector read returned HTTP {}. Verify the subsystem, admin API and read permissions.",
                status.as_u16()
            )));
        }
        let invalid =
            || refuse("Expected a complete JSON array from the X-Road admin API (maximum 4 MiB).");
        let mime = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        if !mime
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .eq_ignore_ascii_case("application/json")
        {
            return Err(invalid());
        }
        let mut bytes = Vec::new();
        response
            .take(MAX_RESPONSE + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| invalid())?;
        if bytes.len() as u64 > MAX_RESPONSE {
            return Err(invalid());
        }
        match parse_json_strict(&bytes).map_err(|_| invalid())? {
            Value::Array(rows) => Ok(rows),
            _ => Err(invalid()),
        }
    }

    pub fn create(&self, change: &Value) -> Result<()> {
        let path = change["path"].as_str().ok_or(super::Failure::Internal)?;
        let response = self
            .client
            .post(format!("{}{path}", self.origin))
            .header(AUTHORIZATION, self.authorization.clone())
            .json(&change["body"])
            .send()
            .map_err(|_| write_failure("Write outcome unknown."))?;
        if response.status() != StatusCode::CREATED {
            return Err(write_failure(&format!(
                "Connector write returned HTTP {}.",
                response.status().as_u16()
            )));
        }
        // The persisted configuration, including generated IDs, is verified
        // with a fresh read after every POST.
        Ok(())
    }
}

// SPDX-License-Identifier: Apache-2.0
//! Release-asset acquisition and integrity checks shared by bootstrap and manager.

use crate::Asset;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use ureq::tls::{Certificate, RootCerts, TlsConfig};

const MAX_METADATA_BYTES: usize = 16 * 1024 * 1024;

/// Why a release file could not be opened.
struct OpenError {
    /// The file does not exist. Every other failure leaves this open.
    missing: bool,
    message: String,
}

impl From<String> for OpenError {
    fn from(message: String) -> Self {
        Self {
            missing: false,
            message,
        }
    }
}

impl From<OpenError> for String {
    fn from(error: OpenError) -> Self {
        error.message
    }
}

pub struct AssetProvider {
    release: String,
    asset_dir: Option<PathBuf>,
}

impl AssetProvider {
    pub fn new(release: &str, asset_dir: Option<PathBuf>) -> Result<Self, String> {
        let version = release
            .strip_prefix('v')
            .ok_or("release must start with v")?;
        let parts: Vec<&str> = version.split('.').collect();
        if parts.len() != 3
            || parts.iter().any(|part| {
                part.is_empty()
                    || (part.len() > 1 && part.starts_with('0'))
                    || !part.bytes().all(|byte| byte.is_ascii_digit())
                    || part.parse::<u64>().is_err()
            })
        {
            return Err("release must be an exact canonical vX.Y.Z tag".into());
        }
        Ok(Self {
            release: release.to_owned(),
            asset_dir,
        })
    }

    /// Refuse an asset directory that lacks any of these files, and name every
    /// one it lacks. A release from the network is not looked at here.
    pub fn check_present<'a>(
        &self,
        names: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), String> {
        let Some(directory) = &self.asset_dir else {
            return Ok(());
        };
        let missing: Vec<&str> = names
            .into_iter()
            .filter(|name| fs::symlink_metadata(directory.join(name)).is_err())
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        Err(format!(
            "asset directory {} lacks {}. Download each from the page of release {}",
            directory.display(),
            missing.join(", "),
            self.release
        ))
    }

    /// Fetch a small manifest or checksum list before its digest is known.
    /// Callers must verify it against the expected checksum before using it.
    pub fn fetch_metadata(&self, name: &str) -> Result<Vec<u8>, String> {
        read_metadata(name, self.open(name)?)
    }

    /// Like `fetch_metadata`, but a file that does not exist is `None`.
    pub fn fetch_optional_metadata(&self, name: &str) -> Result<Option<Vec<u8>>, String> {
        match self.open(name) {
            Ok(reader) => read_metadata(name, reader).map(Some),
            Err(error) if error.missing => Ok(None),
            Err(error) => Err(error.message),
        }
    }

    /// Create an asset in a staging directory and make it usable only after
    /// both its exact length and SHA-256 match the release manifest.
    pub fn fetch(&self, asset: &Asset, destination: &Path) -> Result<(), String> {
        asset.validate()?;
        let mut reader = self.open(&asset.name)?;
        let mut writer = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(destination)
            .map_err(|error| format!("cannot stage {}: {error}", asset.name))?;
        let result = (|| {
            let mut hash = Sha256::new();
            let mut total = 0_u64;
            let mut buffer = [0_u8; 64 * 1024];
            loop {
                let count = reader
                    .read(&mut buffer)
                    .map_err(|error| format!("cannot read {}: {error}", asset.name))?;
                if count == 0 {
                    break;
                }
                total = total
                    .checked_add(count as u64)
                    .ok_or("asset size overflow")?;
                if total > asset.size {
                    return Err(format!("asset {} exceeds published size", asset.name));
                }
                hash.update(&buffer[..count]);
                writer
                    .write_all(&buffer[..count])
                    .map_err(|error| format!("cannot stage {}: {error}", asset.name))?;
            }
            if total != asset.size || hex::encode(hash.finalize()) != asset.sha256 {
                return Err(format!(
                    "asset {} does not match published digest and size",
                    asset.name
                ));
            }
            writer
                .sync_all()
                .map_err(|error| format!("cannot sync {}: {error}", asset.name))?;
            Ok(())
        })();
        match result {
            Ok(()) => Ok(()),
            Err(error) => {
                drop(writer);
                match fs::remove_file(destination) {
                    Ok(()) => Err(error),
                    Err(cleanup) => Err(format!(
                        "{error}; cannot remove incomplete staging file {}: {cleanup}",
                        destination.display()
                    )),
                }
            }
        }
    }

    fn open(&self, name: &str) -> Result<Box<dyn Read>, OpenError> {
        safe_name(name)?;
        if let Some(directory) = &self.asset_dir {
            let path = directory.join(name);
            let metadata = fs::symlink_metadata(&path).map_err(|error| OpenError {
                missing: error.kind() == std::io::ErrorKind::NotFound,
                message: format!("cannot inspect asset {name}: {error}"),
            })?;
            if !metadata.file_type().is_file() {
                return Err(format!("asset {name} must be a regular file").into());
            }
            return File::open(&path)
                .map(|file| Box::new(file) as Box<dyn Read>)
                .map_err(|error| format!("cannot open asset {name}: {error}").into());
        }
        let url = format!(
            "https://github.com/registrystack/registry-stack/releases/download/{}/{name}",
            self.release
        );
        let response = download(&url).map_err(|error| download_error(name, &error))?;
        Ok(Box::new(response.into_body().into_reader()))
    }
}

/// Download with the trust of the shared `registry-platform-httputil` clients:
/// the built-in public authorities and the system ones, which `SSL_CERT_FILE`
/// replaces. `ureq` takes one set at a time, so the system set is tried only
/// for a certificate that the built-in one does not confirm.
fn download(url: &str) -> Result<ureq::http::Response<ureq::Body>, ureq::Error> {
    let get = |roots| {
        let config = ureq::Agent::config_builder()
            .https_only(true)
            .timeout_connect(Some(Duration::from_secs(15)))
            .timeout_global(Some(Duration::from_secs(300)))
            .max_redirects(5)
            .tls_config(TlsConfig::builder().root_certs(roots).build())
            .build();
        ureq::Agent::from(config).get(url).call()
    };
    get(RootCerts::WebPki).or_else(|error| {
        if !is_certificate_error(&error) {
            return Err(error);
        }
        let system = rustls_native_certs::load_native_certs()
            .certs
            .iter()
            .map(|certificate| Certificate::from_der(certificate).to_owned())
            .collect::<Vec<_>>();
        get(RootCerts::from(system))
    })
}

/// `ureq` hands on the TLS library's certificate refusal as an I/O error, so
/// only its text tells it from other failures.
fn is_certificate_error(error: &ureq::Error) -> bool {
    // new-code: allow(error-text-match): the launcher does not depend on `rustls` itself, and a test pins this text
    error.to_string().contains("invalid peer certificate")
}

/// Why the bundle that `SSL_CERT_FILE` names adds no authority, if it is set.
fn unloaded_certificate_file() -> Option<String> {
    let file = std::env::var_os("SSL_CERT_FILE")?;
    let loaded = rustls_native_certs::load_native_certs();
    let reason = if !loaded.errors.is_empty() {
        let errors: Vec<_> = loaded.errors.iter().map(ToString::to_string).collect();
        errors.join("; ")
    } else if loaded.certs.is_empty() {
        "it holds no PEM certificate".into()
    } else {
        return None;
    };
    Some(format!(
        "SSL_CERT_FILE is set to {}, but its certificates could not be loaded: {reason}",
        Path::new(&file).display()
    ))
}

fn download_error(name: &str, error: &ureq::Error) -> OpenError {
    let mut message = format!("cannot fetch release asset {name}: {error}");
    if is_certificate_error(error) {
        if let Some(reason) = unloaded_certificate_file() {
            message.push_str(&format!(". {reason}"));
        }
        message.push_str(
            ". If a proxy on your network signs HTTPS traffic again, add its certificate \
             authority to the system trust store or name a bundle that holds it in \
             SSL_CERT_FILE. Or download the release files another way and pass their \
             directory with --asset-dir DIR",
        );
    }
    OpenError {
        missing: matches!(error, ureq::Error::StatusCode(404)),
        message,
    }
}

fn read_metadata(name: &str, reader: impl Read) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    reader
        .take((MAX_METADATA_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read {name}: {error}"))?;
    if bytes.len() > MAX_METADATA_BYTES {
        return Err(format!("release metadata {name} exceeds 16 MiB"));
    }
    Ok(bytes)
}

pub fn checksum_for(raw: &[u8], wanted: &str) -> Result<String, String> {
    safe_name(wanted)?;
    let text = std::str::from_utf8(raw).map_err(|_| "SHA256SUMS is not UTF-8")?;
    let mut found = None;
    for line in text.lines() {
        let (digest, name) = line
            .split_once("  ")
            .ok_or("SHA256SUMS has a malformed line")?;
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err("SHA256SUMS has an invalid SHA-256 digest".into());
        }
        safe_name(name)?;
        if name == wanted && found.replace(digest.to_owned()).is_some() {
            return Err(format!("SHA256SUMS repeats {wanted}"));
        }
    }
    found.ok_or_else(|| format!("SHA256SUMS omits {wanted}"))
}

pub fn verify_bytes(name: &str, bytes: &[u8], expected: &str) -> Result<(), String> {
    let observed = hex::encode(Sha256::digest(bytes));
    if observed != expected {
        return Err(format!("release asset checksum mismatch: {name}"));
    }
    Ok(())
}

fn safe_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err("asset name must be a safe basename".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_not_found_counts_as_a_missing_file() {
        assert!(download_error("name", &ureq::Error::StatusCode(404)).missing);
        for error in [
            ureq::Error::StatusCode(403),
            ureq::Error::StatusCode(500),
            ureq::Error::HostNotFound,
            ureq::Error::ConnectionFailed,
        ] {
            let error = download_error("name", &error);
            assert!(!error.missing, "{}", error.message);
        }
    }

    /// Answer HTTPS for `localhost` under a new private authority, as a proxy
    /// that signs traffic again does. Returns the URL and the authority.
    fn serve_under_private_authority() -> (String, String) {
        use base64::Engine as _;
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

        let mut authority = CertificateParams::new(Vec::new()).unwrap();
        authority.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let authority_key = KeyPair::generate().unwrap();
        let authority_pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD
                .encode(authority.self_signed(&authority_key).unwrap().der())
        );
        let key = KeyPair::generate().unwrap();
        let certificate = CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .signed_by(&key, &Issuer::new(authority, authority_key))
            .unwrap();
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                key.serialize_der().try_into().unwrap(),
            )
            .unwrap();
        let config = std::sync::Arc::new(config);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let connection = rustls::ServerConnection::new(config.clone()).unwrap();
                let mut stream = rustls::StreamOwned::new(connection, stream.unwrap());
                // A client that refuses the certificate ends the connection.
                if stream.read(&mut [0; 4096]).is_ok() {
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\nconnection: close\r\n\r\nasset",
                    );
                    stream.conn.send_close_notify();
                    let _ = stream.flush();
                }
            }
        });
        (format!("https://localhost:{port}/asset"), authority_pem)
    }

    /// Set for a test that another test runs in its own process.
    const CHILD: &str = "RSTACK_TEST_ASSETS_CHILD";

    /// Run a test below in its own process, because it reads `SSL_CERT_FILE`.
    fn run_child(name: &str) {
        let directory = tempfile::tempdir().unwrap();
        let bundle = directory.path().join("roots.pem");
        fs::write(&bundle, "").unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("assets::tests::{name}")])
            .env(CHILD, "1")
            .env("SSL_CERT_FILE", &bundle)
            .env_remove("SSL_CERT_DIR")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    }

    #[test]
    fn a_download_trusts_the_authority_that_the_system_trusts() {
        run_child("child_trusts_the_named_authority");
    }

    #[test]
    fn child_trusts_the_named_authority() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        let (url, authority) = serve_under_private_authority();
        // Nothing names this authority yet, so the certificate is refused.
        let error = download(&url).unwrap_err();
        assert!(is_certificate_error(&error), "{error}");
        let message = download_error("asset", &error).message;
        for part in [
            "invalid peer certificate",
            "it holds no PEM certificate",
            "--asset-dir",
        ] {
            assert!(message.contains(part), "{message}");
        }

        let bundle = PathBuf::from(std::env::var_os("SSL_CERT_FILE").unwrap());
        fs::remove_file(&bundle).unwrap();
        let error = download(&url).unwrap_err();
        let message = download_error("asset", &error).message;
        let named = format!("SSL_CERT_FILE is set to {}", bundle.display());
        for part in [named.as_str(), "could not be loaded", "--asset-dir"] {
            assert!(message.contains(part), "{message}");
        }

        fs::write(&bundle, authority).unwrap();
        let mut body = download(&url).unwrap().into_body();
        assert_eq!(body.read_to_string().unwrap(), "asset");
    }

    #[test]
    fn a_download_refuses_plain_http() {
        let error = download("http://localhost:1/asset").unwrap_err();
        assert!(matches!(error, ureq::Error::RequireHttpsOnly(_)), "{error}");
    }
}

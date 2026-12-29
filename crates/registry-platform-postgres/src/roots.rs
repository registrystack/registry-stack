// SPDX-License-Identifier: Apache-2.0
//! The trust roots of a database CA bundle (`caBundleRef`, Notifications’
//! `tlsTrustProfiles.*.bundleRef`), read one way by every runtime, `rstack
//! dev` and the `provision` tools, so they accept and refuse the same bundles.
//!
//! A bundle is PEM bytes. Text outside the certificate blocks is ignored
//! whatever its encoding, a leading byte-order mark is skipped, and blocks
//! that are not certificates are skipped. Each certificate must be one a TLS
//! client can trust, and the bundle must hold at least one.

use rustls::pki_types::CertificateDer;
use rustls::RootCertStore;

/// The largest CA bundle read: 1 MiB.
pub const MAX_PEM_ROOTS_BYTES: usize = 1024 * 1024;

/// Why a CA bundle was refused. No variant carries a value from the bundle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PemRootsError {
    /// The bundle is larger than [`MAX_PEM_ROOTS_BYTES`].
    TooLarge,
    /// A PEM block, of a certificate or another known kind, is not valid.
    InvalidPem,
    /// A certificate cannot be used as a trust root.
    UnusableCertificate,
    /// The bundle holds no certificate.
    NoCertificate,
}

impl PemRootsError {
    /// What is wrong, without a value.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::TooLarge => "the CA bundle is larger than 1 MiB",
            Self::InvalidPem => "a PEM block in the CA bundle is not valid",
            Self::UnusableCertificate => {
                "a certificate in the CA bundle cannot be used as a trusted root"
            }
            Self::NoCertificate => "the CA bundle holds no PEM certificate",
        }
    }

    /// The fix.
    #[must_use]
    pub const fn suggested_action(self) -> &'static str {
        match self {
            Self::TooLarge => "Keep only the roots the database needs, within 1 MiB.",
            Self::InvalidPem | Self::UnusableCertificate => {
                "Replace the bundle with the database server's root certificates, each as a complete PEM CERTIFICATE block."
            }
            Self::NoCertificate => {
                "Put the database server's root certificates in the bundle as PEM CERTIFICATE blocks."
            }
        }
    }
}

impl std::fmt::Display for PemRootsError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message())
    }
}

impl std::error::Error for PemRootsError {}

const BYTE_ORDER_MARK: &[u8] = b"\xEF\xBB\xBF";

/// Every certificate of a CA bundle, each checked as a trust root.
pub fn pem_roots(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, PemRootsError> {
    Ok(read(pem)?.0)
}

/// A CA bundle's certificates as the root store of a TLS client.
pub fn pem_root_store(pem: &[u8]) -> Result<RootCertStore, PemRootsError> {
    Ok(read(pem)?.1)
}

/// The certificates and the store they were each checked into, so a
/// certificate a TLS client would refuse is refused here.
fn read(pem: &[u8]) -> Result<(Vec<CertificateDer<'static>>, RootCertStore), PemRootsError> {
    use rustls::pki_types::pem::PemObject as _;

    if pem.len() > MAX_PEM_ROOTS_BYTES {
        return Err(PemRootsError::TooLarge);
    }
    let pem = pem.strip_prefix(BYTE_ORDER_MARK).unwrap_or(pem);
    let mut certificates = Vec::new();
    let mut store = RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(pem) {
        let certificate = certificate.map_err(|_| PemRootsError::InvalidPem)?;
        store
            .add(certificate.clone())
            .map_err(|_| PemRootsError::UnusableCertificate)?;
        certificates.push(certificate);
    }
    if certificates.is_empty() {
        return Err(PemRootsError::NoCertificate);
    }
    Ok((certificates, store))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn certificate_pem() -> String {
        use base64::Engine as _;
        let issued = rcgen::generate_simple_self_signed(vec!["db.example".to_owned()]).unwrap();
        let body = base64::engine::general_purpose::STANDARD.encode(issued.cert.der().as_ref());
        let lines: Vec<_> = body
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect();
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            lines.join("\n")
        )
    }

    #[test]
    fn every_text_shape_of_a_bundle_is_read() {
        let first = certificate_pem();
        let second = certificate_pem();
        let bom = [b"\xEF\xBB\xBF".as_slice(), first.as_bytes()].concat();
        let crlf = first.replace('\n', "\r\n");
        let several = format!("issuer comment\n{first}\n{second}  \n");
        // Explanatory text outside the blocks in Latin-1, not UTF-8.
        let latin1 = [b"Autorit\xE9 racine\n".as_slice(), first.as_bytes()].concat();
        let with_key =
            format!("{first}-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----\n");
        for (name, bundle, count) in [
            ("bom", bom.as_slice(), 1),
            ("crlf", crlf.as_bytes(), 1),
            ("several", several.as_bytes(), 2),
            ("latin1", latin1.as_slice(), 1),
            ("other block", with_key.as_bytes(), 1),
        ] {
            assert_eq!(
                pem_roots(bundle).map(|roots| roots.len()),
                Ok(count),
                "{name}"
            );
            assert_eq!(
                pem_root_store(bundle).map(|store| store.len()),
                Ok(count),
                "{name}"
            );
        }
    }

    #[test]
    fn a_bundle_without_a_usable_certificate_is_refused_with_its_reason() {
        let unusable = "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n";
        let truncated = "-----BEGIN CERTIFICATE-----\nMIIB\n";
        let oversized = vec![b'#'; MAX_PEM_ROOTS_BYTES + 1];
        for (name, bundle, error) in [
            ("empty", b"".as_slice(), PemRootsError::NoCertificate),
            ("text", b"not a certificate\n", PemRootsError::NoCertificate),
            ("binary", &[0xff, 0xfe, 0xfd], PemRootsError::NoCertificate),
            ("truncated", truncated.as_bytes(), PemRootsError::InvalidPem),
            (
                "unusable",
                unusable.as_bytes(),
                PemRootsError::UnusableCertificate,
            ),
            ("oversized", &oversized, PemRootsError::TooLarge),
        ] {
            assert_eq!(pem_roots(bundle), Err(error), "{name}");
            assert_eq!(pem_root_store(bundle).err(), Some(error), "{name}");
            assert!(!error.message().is_empty() && !error.suggested_action().is_empty());
        }
    }

    #[test]
    fn a_malformed_block_of_any_kind_is_named_as_a_pem_block() {
        // A truncated PUBLIC KEY block is as malformed as a certificate one.
        let bundle = "-----BEGIN PUBLIC KEY-----\nMIIB\n";
        assert_eq!(pem_roots(bundle.as_bytes()), Err(PemRootsError::InvalidPem));
        let message = PemRootsError::InvalidPem.message();
        assert!(message.contains("PEM block"), "{message}");
        assert!(!message.contains("certificate block"), "{message}");
    }
}

//! A credential-bearing connection to an operator's private service relay.

use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use thiserror::Error;
use url::{Host, Url};

use crate::{loopback, select::SystemLookup};

use super::{outbound::outbound_builder, OutboundOptions, ServiceBaseUrl, ServiceBaseUrlError};

/// One HTTP(S) origin confined to private addresses, or one Unix socket.
///
/// The operator must restrict access to the relay. Clients build every
/// request against the relay's validated base URL.
#[derive(Clone)]
pub struct PrivateServiceRelay {
    base_url: ServiceBaseUrl,
    #[cfg(unix)]
    socket: Option<PathBuf>,
}

impl PrivateServiceRelay {
    /// Validate a relay URL without DNS or network I/O.
    pub fn network(url: Url) -> Result<Self, PrivateServiceRelayError> {
        ServiceBaseUrl::check_authority(&url)?;
        ServiceBaseUrl::check_path(&url)?;
        let allowed_host = match url.host() {
            Some(Host::Ipv4(ip)) => relay_address_allowed(ip.into()),
            Some(Host::Ipv6(ip)) => relay_address_allowed(ip.into()),
            Some(Host::Domain(host)) => host.parse::<Name>().is_ok(),
            None => false,
        };
        if !allowed_host || !matches!(url.scheme(), "http" | "https") {
            return Err(PrivateServiceRelayError::InvalidDestination);
        }
        Ok(Self {
            base_url: ServiceBaseUrl(url),
            #[cfg(unix)]
            socket: None,
        })
    }

    /// Bind the request path and authority to a connection over a Unix socket.
    #[cfg(unix)]
    pub fn unix(socket: &str, base_url: ServiceBaseUrl) -> Result<Self, PrivateServiceRelayError> {
        // Keep the socket form portable across the platforms the relay runs on.
        let valid_path = socket.len() <= 100
            && socket
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && !b"?#".contains(&byte))
            && socket
                .strip_prefix('/')
                .is_some_and(|path| path.split('/').all(|part| !matches!(part, "" | "." | "..")));
        if !valid_path || base_url.scheme() != "http" {
            return Err(PrivateServiceRelayError::InvalidDestination);
        }
        Ok(Self {
            base_url,
            socket: Some(PathBuf::from(socket)),
        })
    }

    #[must_use]
    pub fn base_url(&self) -> &ServiceBaseUrl {
        &self.base_url
    }

    #[must_use]
    pub fn uses_socket(&self) -> bool {
        #[cfg(unix)]
        {
            self.socket.is_some()
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    /// Check every address the configured name resolves to at startup.
    /// Return false if DNS is unavailable. The client will resolve again on connect.
    pub async fn check_startup(
        &self,
        timeout: std::time::Duration,
    ) -> Result<bool, PrivateServiceRelayError> {
        self.check_startup_resolved_by(timeout, &SystemLookup).await
    }

    async fn check_startup_resolved_by(
        &self,
        timeout: std::time::Duration,
        lookup: &dyn Resolve,
    ) -> Result<bool, PrivateServiceRelayError> {
        let Some(host) = self.dns_name() else {
            return Ok(true);
        };
        let name = host
            .parse()
            .map_err(|_| PrivateServiceRelayError::InvalidDestination)?;
        match tokio::time::timeout(timeout, resolve_relay(lookup.resolve(name))).await {
            Ok(Ok(_)) => Ok(true),
            Ok(Err(ResolutionError::AddressDenied)) => {
                Err(PrivateServiceRelayError::InvalidDestination)
            }
            Ok(Err(ResolutionError::Unavailable)) | Err(_) => Ok(false),
        }
    }

    /// Build a hardened HTTP client for the relay. Request URLs must be
    /// constructed from `base_url()`, which also confines literal hosts.
    pub fn build_client(
        &self,
        options: OutboundOptions<'_>,
        report_dns_refusal: fn(&str),
    ) -> Result<reqwest::Client, &'static str> {
        self.build_client_resolved_by(options, report_dns_refusal, Arc::new(SystemLookup))
    }

    fn build_client_resolved_by(
        &self,
        options: OutboundOptions<'_>,
        report_dns_refusal: fn(&str),
        lookup: Arc<dyn Resolve>,
    ) -> Result<reqwest::Client, &'static str> {
        let mut builder = crate::try_reqwest_client_builder()
            .map_err(|_| crate::OutboundClientBuildError::TlsProvider.reason())?;
        #[cfg(unix)]
        if let Some(socket) = &self.socket {
            builder = builder.unix_socket(socket.clone());
        }
        if let Some(host) = self.dns_name() {
            builder = builder.dns_resolver(Arc::new(RelayResolver {
                host: host.to_owned(),
                report_dns_refusal,
                lookup,
            }));
        }
        outbound_builder(options)
            .try_build_from(builder)
            .map_err(|error| error.reason())
    }

    fn dns_name(&self) -> Option<&str> {
        match self.base_url.host() {
            Some(Host::Domain(host)) if !self.uses_socket() => Some(host),
            _ => None,
        }
    }
}

#[derive(Debug, Error)]
pub enum PrivateServiceRelayError {
    #[error("use an HTTP(S) URL to a loopback or private relay address, or a Unix socket (unix:/absolute/path)")]
    InvalidDestination,
    #[error(transparent)]
    InvalidBaseUrl(#[from] ServiceBaseUrlError),
}

fn relay_address_allowed(ip: IpAddr) -> bool {
    !loopback::cloud_metadata_address(ip)
        && (loopback::loopback_address(ip) || loopback::private_address_eligible(ip))
}

#[derive(Debug, Error)]
enum ResolutionError {
    #[error("the relay name resolved to an address outside loopback or private address space")]
    AddressDenied,
    #[error("the relay name could not be resolved")]
    Unavailable,
}

async fn resolve_relay(resolution: Resolving) -> Result<Addrs, ResolutionError> {
    let addresses: Vec<SocketAddr> = resolution
        .await
        .map_err(|_| ResolutionError::Unavailable)?
        .collect();
    if addresses.is_empty() {
        return Err(ResolutionError::Unavailable);
    }
    if !addresses
        .iter()
        .all(|address| relay_address_allowed(address.ip()))
    {
        return Err(ResolutionError::AddressDenied);
    }
    Ok(Box::new(addresses.into_iter()))
}

struct RelayResolver {
    host: String,
    report_dns_refusal: fn(&str),
    lookup: Arc<dyn Resolve>,
}

impl Resolve for RelayResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = self.host.clone();
        let report_dns_refusal = self.report_dns_refusal;
        let resolution = name
            .as_str()
            .eq_ignore_ascii_case(&host)
            .then(|| self.lookup.resolve(name));
        Box::pin(async move {
            let resolution = resolution.ok_or(ResolutionError::AddressDenied)?;
            resolve_relay(resolution).await.map_err(|error| {
                report_dns_refusal(&host);
                error.into()
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use wiremock::{matchers, Mock, MockServer, ResponseTemplate};

    use super::*;

    const HOST: &str = "relay.example.test";
    const IPV6_METADATA: [&str; 2] = ["fd20:ce::254", "fd00:c1::a9fe:a9fe"];
    const OPTIONS: OutboundOptions<'static> = OutboundOptions {
        request_timeout: Duration::from_secs(2),
        connect_timeout: Duration::from_secs(1),
        user_agent: None,
        trusted_root_certificates: None,
    };

    struct FixedAnswers(Vec<SocketAddr>);

    impl Resolve for FixedAnswers {
        fn resolve(&self, name: Name) -> Resolving {
            assert_eq!(name.as_str(), HOST);
            let answers: Addrs = Box::new(self.0.clone().into_iter());
            Box::pin(std::future::ready(Ok(answers)))
        }
    }

    #[test]
    fn metadata_literals_are_refused() {
        for ip in IPV6_METADATA {
            let url = format!("http://[{ip}]/source/").parse().unwrap();
            assert!(
                matches!(
                    PrivateServiceRelay::network(url),
                    Err(PrivateServiceRelayError::InvalidDestination)
                ),
                "{ip}"
            );
        }
    }

    #[tokio::test]
    async fn metadata_in_startup_dns_answers_refuses_the_relay() {
        let relay = PrivateServiceRelay::network(format!("http://{HOST}/source/").parse().unwrap())
            .unwrap();
        for ip in IPV6_METADATA {
            let lookup = FixedAnswers(vec![SocketAddr::new(ip.parse().unwrap(), 0)]);
            assert!(
                matches!(
                    relay
                        .check_startup_resolved_by(OPTIONS.connect_timeout, &lookup)
                        .await,
                    Err(PrivateServiceRelayError::InvalidDestination)
                ),
                "{ip}"
            );
        }
    }

    #[tokio::test]
    async fn metadata_in_connection_dns_answers_refuses_all_addresses() {
        for ip in IPV6_METADATA {
            let resolver = RelayResolver {
                host: HOST.into(),
                report_dns_refusal: |host| assert_eq!(host, HOST),
                lookup: Arc::new(FixedAnswers(vec![
                    "[::1]:0".parse().unwrap(),
                    SocketAddr::new(ip.parse().unwrap(), 0),
                ])),
            };
            let result = resolver.resolve(HOST.parse().unwrap()).await;
            assert!(
                matches!(result, Err(error) if matches!(error.downcast_ref(), Some(ResolutionError::AddressDenied))),
                "{ip}"
            );
        }
    }

    #[tokio::test]
    async fn startup_requires_all_answers_to_be_private_if_dns_is_available() {
        let relay = PrivateServiceRelay::network(format!("http://{HOST}/source/").parse().unwrap())
            .unwrap();
        for (addresses, expected) in [
            (&["10.0.0.7:0", "[fd00::7]:0"][..], Some(true)),
            (&["10.0.0.7:0", "192.0.2.1:0"], None),
            (&["192.0.2.1:0"], None),
            (&[], Some(false)),
        ] {
            let lookup = FixedAnswers(
                addresses
                    .iter()
                    .map(|address| address.parse().unwrap())
                    .collect(),
            );
            let result = relay
                .check_startup_resolved_by(OPTIONS.connect_timeout, &lookup)
                .await;
            assert_eq!(result.ok(), expected);
        }
    }

    #[tokio::test]
    async fn a_public_dns_answer_at_connect_refuses_before_sending_to_any_address() {
        static REPORTED: AtomicBool = AtomicBool::new(false);
        let server = MockServer::start().await;
        Mock::given(matchers::method("GET"))
            .and(matchers::path("/source/v1/registry"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let port = server.address().port();
        let relay =
            PrivateServiceRelay::network(format!("http://{HOST}:{port}/source/").parse().unwrap())
                .unwrap();
        let local = *server.address();
        let private_lookup = Arc::new(FixedAnswers(vec![local]));
        assert!(relay
            .check_startup_resolved_by(OPTIONS.connect_timeout, private_lookup.as_ref())
            .await
            .unwrap());
        let url = relay.base_url().join("v1/registry").unwrap();
        let client = relay
            .build_client_resolved_by(
                OPTIONS,
                |_| panic!("private DNS answer refused"),
                private_lookup,
            )
            .unwrap();
        assert!(client
            .get(url.clone())
            .send()
            .await
            .unwrap()
            .status()
            .is_success());

        let changed_lookup = Arc::new(FixedAnswers(vec![local, "192.0.2.1:0".parse().unwrap()]));
        let client = relay
            .build_client_resolved_by(
                OPTIONS,
                |host| {
                    assert_eq!(host, HOST);
                    REPORTED.store(true, Ordering::SeqCst);
                },
                changed_lookup,
            )
            .unwrap();
        assert!(client
            .get(url)
            .bearer_auth("fixture-bearer")
            .send()
            .await
            .unwrap_err()
            .is_connect());
        assert!(REPORTED.load(Ordering::SeqCst));
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_relay_uses_the_socket_and_retains_the_http_prefix() {
        use axum::{
            http::{header::AUTHORIZATION, HeaderMap, StatusCode},
            routing::get,
            Router,
        };

        let directory = tempfile::Builder::new().prefix("r").tempdir().unwrap();
        let socket = directory.path().join("r");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let app = Router::new().route(
            "/source/v1/registry",
            get(|headers: HeaderMap| async move {
                assert!(headers
                    .get(AUTHORIZATION)
                    .is_some_and(|header| header == "Bearer fixture-bearer"));
                StatusCode::NO_CONTENT
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let base = ServiceBaseUrl::new("http://localhost/source/".parse().unwrap()).unwrap();
        let relay = PrivateServiceRelay::unix(socket.to_str().unwrap(), base).unwrap();
        let client = relay
            .build_client(OPTIONS, |_| panic!("a Unix relay must not use DNS"))
            .unwrap();
        let url = relay.base_url().join("v1/registry").unwrap();
        let response = client
            .get(url)
            .bearer_auth("fixture-bearer")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        server.abort();
    }
}

// SPDX-License-Identifier: Apache-2.0
//! Resolve once per hop, admit the entire answer set and give the HTTP
//! client only those addresses. Never forward a redirect automatically.
use super::*;
use external::{PartValue, Payload};
use http::select::{select_credential_destination, select_destination, SelectedDestination};
use reqwest::{
    dns,
    header::{self, HeaderMap, HeaderName, HeaderValue},
};
use std::{
    io,
    net::{IpAddr, SocketAddr},
};
use url::Host;
use zeroize::Zeroizing;

fn checked(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or(Error::Denied)
}

impl Config {
    pub(super) fn select(&self, url: &Url) -> Result<SelectedDestination> {
        let host = url.host_str().ok_or(Error::Denied)?.trim_end_matches('.');
        checked(
            url.fragment().is_none()
                && url.port_or_known_default().is_some_and(|p| p != 0)
                && !host.is_empty()
                && http::loopback::loopback_host(host).is_none()
                && !host.ends_with(".localhost")
                && !matches!(
                    host,
                    "metadata"
                        | "metadata.google.internal"
                        | "metadata.goog"
                        | "instance-data"
                        | "instance-data.ec2.internal"
                )
                && url[url::Position::BeforePath..].len()
                    <= destination::MAX_DESTINATION_TARGET_BYTES
                && url[..url::Position::BeforePath].len()
                    <= destination::MAX_DESTINATION_ORIGIN_URL_BYTES
                && url.query_pairs().count()
                    <= destination::MAX_DESTINATION_REQUEST_QUERY_COMPONENTS,
        )?;
        let ranges = self
            .allowed_private_cidrs
            .ranges()
            .map_err(|_invalid_private_ranges| Error::Denied)?;
        let select = if self.authentication == Authentication::Bearer {
            select_credential_destination
        } else {
            select_destination
        };
        let selected = select(url, Some(self.transport.into()), &ranges)
            .map_err(|_disallowed_destination| Error::Denied)?;
        checked(selected.admits_url(url))?;
        match url.host().ok_or(Error::Denied)? {
            Host::Ipv4(ip) => self.admit(&selected, ip.into())?,
            Host::Ipv6(ip) => self.admit(&selected, ip.into())?,
            Host::Domain(_) => {}
        }
        Ok(selected)
    }

    fn admit(&self, selected: &SelectedDestination, ip: IpAddr) -> Result<()> {
        // Do not admit tunnel or translation addresses even if the embedded
        // IPv4 address would be permitted on its own.
        if let IpAddr::V6(v6) = ip {
            let s = v6.segments();
            checked(
                v6.to_ipv4().is_none()
                    && s[0] != 0x2002
                    && s[..2] != [0x2001, 0]
                    && s[..2] != [0x64, 0xff9b],
            )?;
        }
        let policy = destination::ProductionAddressPolicy::new(selected.allowed_private_cidrs())
            .map_err(|_invalid_address_policy| Error::Denied)?;
        policy
            .classify(ip)
            .map_err(|_disallowed_address| Error::Denied)?;
        checked((self.network == Network::Private) == http::loopback::private_address_eligible(ip))
    }

    async fn resolve(&self, url: &Url) -> Result<Pin> {
        let selection = self.select(url)?;
        let host = url.host_str().ok_or(Error::Denied)?.to_owned();
        let port = url.port_or_known_default().ok_or(Error::Denied)?;
        let addresses = match url.host().ok_or(Error::Denied)? {
            Host::Ipv4(ip) => vec![SocketAddr::new(ip.into(), port)],
            Host::Ipv6(ip) => vec![SocketAddr::new(ip.into(), port)],
            Host::Domain(name) => {
                static RESOLVING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(
                    destination::MAX_CONCURRENT_DESTINATION_RESOLUTIONS,
                );
                let _permit = RESOLVING
                    .acquire()
                    .await
                    .map_err(|_resolver_closed| Error::Unavailable)?;
                let absolute = format!("{}.", name.trim_end_matches('.'));
                tokio::net::lookup_host((absolute, port))
                    .await
                    .map_err(|_dns_lookup_failed| Error::Unavailable)?
                    .take(destination::MAX_DESTINATION_RESOLVER_ANSWERS + 1)
                    .collect::<Vec<_>>()
            }
        };
        if addresses.is_empty() {
            return Err(Error::Unavailable);
        }
        checked(addresses.len() <= destination::MAX_DESTINATION_RESOLVER_ANSWERS)?;
        for addr in &addresses {
            self.admit(&selection, addr.ip())?;
            checked(addr.port() == port)?;
        }
        Ok(Pin { host, addresses })
    }
}

struct Pin {
    host: String,
    addresses: Vec<SocketAddr>,
}

impl dns::Resolve for Pin {
    fn resolve(&self, name: dns::Name) -> dns::Resolving {
        if !name.as_str().eq_ignore_ascii_case(&self.host) {
            return Box::pin(async {
                Err(io::Error::from(io::ErrorKind::PermissionDenied).into())
            });
        }
        let answers = self.addresses.clone();
        Box::pin(async move { Ok(Box::new(answers.into_iter()) as dns::Addrs) })
    }
}

pub(super) struct Response {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Zeroizing<Vec<u8>>,
}

pub(super) enum Reply {
    Answer(Response),
    /// Another address at the same origin.
    Redirect(Url),
    OverLimit,
}

pub(super) enum Exchange {
    Answered(Response),
    /// This request stayed on this host.
    RequestOverLimit,
    /// The partner answered, so it may have done the work.
    AnswerOverLimit,
    OtherAccount,
}

pub(super) fn single<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>> {
    let mut iter = headers.get_all(name).iter();
    let first = iter.next();
    if iter.next().is_some() {
        return Err(Error::Invalid);
    }
    first
        .map(|v| {
            v.to_str()
                .map_err(|_non_text_response_header| Error::Invalid)
        })
        .transpose()
}

fn content_type(media: &str) -> Result<HeaderValue> {
    HeaderValue::from_str(media).map_err(|_invalid_content_type| Error::Invalid)
}

fn append(origin: &Url, segments: &[String]) -> Result<Url> {
    if segments
        .iter()
        .any(|s| s.chars().any(destination::disallowed_path_scalar))
    {
        return Err(Error::Invalid);
    }
    http::url::append_path_segments(
        origin,
        &segments.iter().map(String::as_str).collect::<Vec<_>>(),
    )
    .map_err(|_invalid_request_path| Error::Invalid)
}

fn parameters(items: Vec<(String, String)>) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(items)
        .finish()
}

/// Keep bytes stable on retry.
fn boundary(key: &str) -> String {
    format!("flow-{}", &sha256_uri(key.as_bytes())[7..])
}

fn part_head(boundary: &str, name: &str, mime: &str) -> String {
    format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\nContent-Type: {mime}\r\n\r\n")
}

fn closing(boundary: &str) -> String {
    format!("--{boundary}--\r\n")
}

/// The size of a body, known from the approved file versions before any file
/// is read.
fn body_size(
    payload: &Payload,
    versions: &BTreeMap<String, files::Version>,
    key: &str,
) -> Result<u64> {
    let file = |name: &String| {
        versions
            .get(name)
            .map(files::Version::size)
            .ok_or(Error::Denied)
    };
    Ok(match payload {
        Payload::Json(data) => canonicalize_json(data)
            .map_err(|_noncanonical_json_payload| Error::Invalid)?
            .len() as u64,
        Payload::Form(items) => parameters(items.clone()).len() as u64,
        Payload::Text(text) => text.len() as u64,
        Payload::File(name) => file(name)?,
        Payload::Multipart(parts) => {
            let boundary = boundary(key);
            let mut size = closing(&boundary).len() as u64;
            for (name, mime, source) in parts {
                let content = match source {
                    PartValue::Text(text) => text.len() as u64,
                    PartValue::File(name) => file(name)?,
                };
                let head = part_head(&boundary, name, mime).len() as u64;
                size = size.saturating_add(content).saturating_add(head + 2);
            }
            size
        }
    })
}

/// The size of a whole request with its address and headers.
fn request_size(method: &str, url: &Url, headers: &HeaderMap, body: Option<u64>) -> u64 {
    let headers: usize = headers
        .iter()
        .map(|(k, v)| k.as_str().len() + v.as_bytes().len() + 4)
        .sum();
    let line = method.len()
        + url[url::Position::BeforePath..].len()
        + url[url::Position::BeforeHost..url::Position::AfterPort].len()
        + 32;
    let framing = body.map_or(0, |length| 20 + length.to_string().len());
    ((headers + line + framing) as u64).saturating_add(body.unwrap_or(0))
}

impl Direct {
    pub(super) fn target(&self, rendered: &Rendered) -> Result<Url> {
        checked(self.config.methods.contains(&rendered.method))?;
        let mut target = match (&self.origin, &rendered.url) {
            (Some(origin), None) => append(origin, &rendered.path)?,
            (None, Some(text)) => registry_platform_yaml::Url::new(text)
                .map_err(|_invalid_destination_url| Error::Denied)?
                .to_url(),
            _ => return Err(Error::Denied),
        };
        if !rendered.query.is_empty() {
            target.query_pairs_mut().extend_pairs(&rendered.query);
        }
        self.config.select(&target)?;
        Ok(target)
    }

    fn recovery_url(&self, template: &str, key: &str) -> Result<Url> {
        let parts = template
            .split('/')
            .skip(1)
            .map(|s| if s == "{operationKey}" { key } else { s }.to_owned())
            .collect::<Vec<_>>();
        append(self.origin.as_ref().ok_or(Error::Denied)?, &parts)
    }

    fn media(&self, payload: &Payload, key: &str) -> Result<String> {
        let mut media = self.mapping.media_type.clone().ok_or(Error::Invalid)?;
        if matches!(payload, Payload::Multipart(_)) {
            media.push_str(&format!("; boundary={}", boundary(key)));
        }
        Ok(media)
    }

    /// The mapped headers of a dispatch. A credential is added at the send.
    fn headers(&self, command: &Command) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        for (name, value) in &command.rendered.headers {
            let mut value =
                HeaderValue::from_str(value).map_err(|_invalid_header_value| Error::Invalid)?;
            value.set_sensitive(true);
            headers.append(
                HeaderName::from_bytes(name.as_bytes())
                    .map_err(|_invalid_header_name| Error::Invalid)?,
                value,
            );
        }
        if self.config.protocol.is_some() {
            headers.insert(
                "x-flow-request-digest",
                HeaderValue::from_str(&command.digest)
                    .map_err(|_invalid_digest_header| Error::Invalid)?,
            );
        }
        Ok(headers)
    }

    /// Refuse a request over the limit of the approved package before it is
    /// reserved. No operator can raise that limit, and nothing has left.
    pub(super) fn check_approved_size(&self, command: &Command, key: &str) -> Result<()> {
        let approved = self.mapping.limits.as_ref();
        let Some(limit) = approved.and_then(|l| l.maximum_request_bytes) else {
            return Ok(());
        };
        let mut headers = self.headers(command)?;
        let body = command.rendered.body.as_ref();
        let size = body
            .map(|payload| {
                headers.insert(
                    header::CONTENT_TYPE,
                    content_type(&self.media(payload, key)?)?,
                );
                body_size(payload, &command.versions, key)
            })
            .transpose()?;
        let method = &command.rendered.method;
        if request_size(method, &command.target, &headers, size) > u64::from(limit.get()) {
            over_limit(&self.operation, "maximumRequestBytes", limit.get() as usize);
            return Err(Error::Invalid);
        }
        Ok(())
    }

    async fn body(
        &self,
        payload: Payload,
        versions: &BTreeMap<String, files::Version>,
        key: &str,
    ) -> Result<(String, Vec<u8>)> {
        let media = self.media(&payload, key)?;
        let bytes = match payload {
            Payload::Json(data) => {
                canonicalize_json(&data).map_err(|_noncanonical_json_payload| Error::Invalid)?
            }
            Payload::Form(items) => parameters(items).into_bytes(),
            Payload::Text(s) => s.into_bytes(),
            Payload::File(name) => self.files.download(versions, &name, &media).await?.to_vec(),
            Payload::Multipart(parts) => {
                // Collisions invalidate the part.
                let boundary = boundary(key);
                let mut out = Vec::new();
                for (name, mime, source) in parts {
                    let bytes = match source {
                        PartValue::Text(v) => Zeroizing::new(v.into_bytes()),
                        PartValue::File(k) => self.files.download(versions, &k, &mime).await?,
                    };
                    if bytes
                        .windows(boundary.len())
                        .any(|s| s == boundary.as_bytes())
                    {
                        return Err(Error::Invalid);
                    }
                    out.extend_from_slice(part_head(&boundary, &name, &mime).as_bytes());
                    out.extend_from_slice(&bytes);
                    out.extend_from_slice(b"\r\n");
                }
                out.extend_from_slice(closing(&boundary).as_bytes());
                out
            }
        };
        Ok((media, bytes))
    }

    async fn client(&self, url: &Url) -> Result<(reqwest::Client, Arc<Pin>)> {
        let start = Instant::now();
        let pin = Arc::new(
            tokio::time::timeout(self.limits.connect, self.config.resolve(url))
                .await
                .map_err(|_resolution_timeout| Error::Unavailable)??,
        );
        let connect = self
            .limits
            .connect
            .checked_sub(start.elapsed())
            .filter(|t| !t.is_zero())
            .ok_or(Error::Unavailable)?;
        let mut builder = http::try_reqwest_client_builder()
            .map_err(|_unavailable_http_builder| Error::Invalid)?
            .use_rustls_tls()
            .http1_only()
            .pool_max_idle_per_host(0)
            .no_proxy()
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .retry(reqwest::retry::never())
            .dns_resolver(pin.clone())
            .timeout(self.limits.attempt)
            .connect_timeout(connect)
            .https_only(self.config.transport == DestinationTransport::VerifiedTls);
        if !self.roots.is_empty() {
            builder = builder.tls_built_in_root_certs(false);
            for root in &self.roots {
                builder = builder.add_root_certificate(root.clone());
            }
        }
        Ok((
            builder
                .build()
                .map_err(|_invalid_transport_configuration| Error::Invalid)?,
            pin,
        ))
    }

    pub(super) async fn exchange(
        &self,
        command: Command,
        r: &Invocation,
        mode: Mode,
        left: &AtomicBool,
    ) -> Result<Exchange> {
        let key = &r.operation_key;
        self.config.take_slot(self.limits.per_minute)?;
        let limit = self.limits.request as u64;
        let mut headers = HeaderMap::new();
        let (method, mut url, mut body) = match mode {
            Mode::Dispatch => {
                headers = self.headers(&command)?;
                let Rendered { method, body, .. } = command.rendered;
                if let Some(payload) = &body {
                    if body_size(payload, &command.versions, key)? > limit {
                        return Ok(Exchange::RequestOverLimit);
                    }
                }
                // Authorize file release before touching Documents. Fetch the live
                // credential for the recipient again immediately before dispatch.
                if !command.versions.is_empty() {
                    self.bearer().await?;
                }
                let body = match body {
                    Some(p) => Some(self.body(p, &command.versions, key).await?),
                    None => None,
                };
                (method, command.target, body)
            }
            Mode::Lookup | Mode::Close => {
                let protocol = self.config.protocol.as_ref().ok_or(Error::Denied)?;
                if mode == Mode::Lookup {
                    (
                        "GET".to_owned(),
                        self.recovery_url(&protocol.lookup_path, key)?,
                        None,
                    )
                } else {
                    let body = canonicalize_json(
                        &json!({"requestKey":key,"requestDigest":command.digest}),
                    )
                    .map_err(|_noncanonical_settlement_request| Error::Invalid)?;
                    (
                        "POST".to_owned(),
                        self.recovery_url(&protocol.settlement_path, key)?,
                        Some(("application/json".to_owned(), body)),
                    )
                }
            }
            Mode::ResumeUpload => return Err(Error::Invalid),
        };
        if let Some((media, _)) = &body {
            headers.insert(header::CONTENT_TYPE, content_type(media)?);
        }
        let verb = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|_invalid_http_method| Error::Invalid)?;
        for hop in 0..=self.limits.redirects {
            if hop > 0 {
                self.config.take_slot(self.limits.per_minute)?;
            }
            let (client, pin) = self.client(&url).await?;
            if let Some(caller) = self.bearer().await?.map(Caller::of) {
                if caller.changed(r) {
                    return Ok(Exchange::OtherAccount);
                }
                headers.insert(
                    header::AUTHORIZATION,
                    caller.token.authorization_header_value(),
                );
            }
            let size = headers
                .iter()
                .map(|(k, v)| k.as_str().len() + v.as_bytes().len() + 4)
                .sum::<usize>();
            let bytes = body.take().map(|(_, b)| b);
            let length = bytes.as_ref().map(|b| b.len() as u64);
            if headers.len() > destination::MAX_DESTINATION_REQUEST_HEADERS
                || size > destination::MAX_DESTINATION_REQUEST_HEADER_BYTES
                || headers
                    .values()
                    .any(|v| v.as_bytes().len() > destination::MAX_DESTINATION_HEADER_VALUE_BYTES)
            {
                return Err(Error::Invalid);
            }
            if request_size(&method, &url, &headers, length) > limit {
                return Ok(Exchange::RequestOverLimit);
            }
            let mut request = client
                .request(verb.clone(), url.clone())
                .headers(headers.clone());
            if let Some(bytes) = bytes {
                request = request.body(bytes)
            }
            // From here on the request may leave. Only a connection that was
            // never made proves that this call sent nothing.
            left.store(true, Ordering::SeqCst);
            let response = request.send().await.map_err(|error| {
                if hop == 0 && error.is_connect() {
                    left.store(false, Ordering::SeqCst);
                }
                failure(error)
            })?;
            checked(
                response
                    .remote_addr()
                    .is_some_and(|a| pin.addresses.contains(&a)),
            )?;
            let follow = hop < self.limits.redirects
                && self.token.is_none()
                && mode == Mode::Dispatch
                && self.mapping.effect == Effect::Read
                && matches!(method.as_str(), "GET" | "HEAD");
            match self.receive(response, follow.then_some(&url)).await? {
                Reply::Answer(response) => return Ok(Exchange::Answered(response)),
                Reply::OverLimit => return Ok(Exchange::AnswerOverLimit),
                Reply::Redirect(next) => {
                    self.config.select(&next)?;
                    url = next;
                }
            }
        }
        Err(Error::Invalid)
    }

    /// Receive one answer. Only a read that may follow a redirect names the
    /// address that it came from.
    pub(super) async fn receive(
        &self,
        response: reqwest::Response,
        follow: Option<&Url>,
    ) -> Result<Reply> {
        let status = response.status().as_u16();
        self.reply(response, follow)
            .await
            .map_err(|e| crate::external::unread(e, status))
    }

    async fn reply(&self, response: reqwest::Response, follow: Option<&Url>) -> Result<Reply> {
        http::validate_response_headers(response.headers(), self.peer).map_err(|e| {
            if e == http::ResponseHeaderError::DevelopmentPeer {
                Error::Denied
            } else {
                Error::Invalid
            }
        })?;
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        if headers.contains_key(header::UPGRADE)
            || single(&headers, "content-encoding")?
                .is_some_and(|v| !v.eq_ignore_ascii_case("identity"))
        {
            return Err(Error::Invalid);
        }
        match status {
            // A read can go again after a refusal. A write may have arrived
            // although something in front of the partner refused it.
            401 if self.mapping.effect == Effect::Read => return Err(Error::Unauthenticated),
            403 | 451 if self.mapping.effect == Effect::Read => return Err(Error::Denied),
            // Only a proxy answers 407.
            407 | 408 | 425 | 429 | 500..=599 => return Err(Error::Unavailable),
            301 | 302 | 303 | 307 | 308 => {
                let url = follow.ok_or(Error::Invalid)?;
                let location = single(&headers, "location")?
                    .filter(|l| !l.contains('\\') && !l.chars().any(char::is_whitespace))
                    .ok_or(Error::Invalid)?;
                return url
                    .join(location)
                    .ok()
                    .filter(|next| next.origin() == url.origin())
                    .map(Reply::Redirect)
                    .ok_or(Error::Invalid);
            }
            200..=299 | 400..=499 => {}
            _ => return Err(Error::Invalid),
        }
        let body = match http::read_bounded(response, self.limits.response as u64).await {
            Ok(body) => body,
            Err(http::BoundedReadError::Transport(_)) => return Err(Error::Unavailable),
            Err(_over_the_limit) => return Ok(Reply::OverLimit),
        };
        Ok(Reply::Answer(Response {
            status,
            headers,
            body: Zeroizing::new(body),
        }))
    }
}

fn failure(error: reqwest::Error) -> Error {
    use std::error::Error as _;
    if error.is_timeout() {
        return Error::Unavailable;
    }
    if error.is_connect() {
        let mut source = error.source();
        while let Some(e) = source {
            let mut io = e.downcast_ref::<io::Error>();
            while let Some(fault) = io {
                if matches!(
                    fault.kind(),
                    io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::BrokenPipe
                        // The partner hung up during the TLS start.
                        | io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::NetworkUnreachable
                        | io::ErrorKind::HostUnreachable
                ) {
                    return Error::Unavailable;
                }
                // The TLS connector wraps the fault, and `source` skips it.
                io = fault.get_ref().and_then(|e| e.downcast_ref());
            }
            source = e.source();
        }
        // TLS or connector policy failure never selects afterBudget.
        return Error::Denied;
    }
    if error.is_request() || error.is_body() {
        Error::Unavailable
    } else {
        Error::Invalid
    }
}

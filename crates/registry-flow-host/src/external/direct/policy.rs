// SPDX-License-Identifier: Apache-2.0
use super::*;

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "HttpAuthentication")
)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Authentication {
    None,
    Bearer,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "HttpNetwork")
)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Network {
    Public,
    Private,
}

/// An operator assertion that the owner binds the original request key to
/// one immutable result, and permanently fences the key on retirement.
#[derive(Clone, Deserialize, Serialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "HttpProtocol")
)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Protocol {
    pub lookup_path: String,
    pub settlement_path: String,
    pub committed_status: BoundedU32<200, 299>,
    pub id_pointer: String,
    pub retired: HttpWhen,
    pub non_commit: Option<HttpWhen>,
    pub acceptance_seconds: Option<BoundedU32<1, 31536000>>,
}

/// Limits are ceilings on a single dispatch, including all permitted hops.
/// Cloning a variant for multiple steps does not reset its sliding window.
#[derive(Clone, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "DirectHttp")
)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Config {
    #[serde(default)]
    pub(super) enabled: bool,
    pub(super) purpose: LocalId,
    pub(super) recipient: LocalId,
    pub(super) effect: Effect,
    pub(super) destination: Destination,
    pub(super) path: Option<String>,
    pub(super) methods: UniqueList<String>,
    pub(super) authentication: Authentication,
    pub(super) transport: DestinationTransport,
    pub(super) network: Network,
    #[serde(default)]
    pub(crate) allowed_private_cidrs: PrivateRanges,
    pub(crate) ca_bundle_ref: Option<SecretReference>,
    pub(super) connect_timeout_milliseconds: BoundedU32<1, 60000>,
    pub(super) attempt_timeout_milliseconds: BoundedU32<1, 60000>,
    pub(super) maximum_request_bytes: BoundedU32<1, 1048576>,
    pub(super) maximum_response_bytes: BoundedU32<1, 1048576>,
    pub(super) maximum_requests_per_minute: BoundedU32<1, 60000>,
    pub(super) maximum_redirects: Option<BoundedU32<0, 5>>,
    #[serde(default)]
    pub(super) verified_fields: UniqueList<String>,
    pub(super) protocol: Option<Protocol>,
    #[serde(default)]
    pub(super) files: BTreeMap<String, FileGrant>,
    #[serde(skip)]
    recent: Arc<Mutex<VecDeque<Instant>>>,
    /// Set by `follow` for an earlier request under these limits.
    #[serde(skip)]
    carried: bool,
}

/// Only what a request says. The rules for reaching its partner stay out, so
/// an earlier request keeps its digest when an operator changes them.
impl Serialize for Config {
    fn serialize<S: serde::Serializer>(&self, out: S) -> std::result::Result<S::Ok, S::Error> {
        let Self {
            enabled,
            purpose,
            recipient,
            effect,
            destination,
            path,
            methods,
            authentication,
            transport,
            verified_fields,
            protocol,
            files,
            network: _,
            allowed_private_cidrs: _,
            ca_bundle_ref: _,
            connect_timeout_milliseconds: _,
            attempt_timeout_milliseconds: _,
            maximum_request_bytes: _,
            maximum_response_bytes: _,
            maximum_requests_per_minute: _,
            maximum_redirects: _,
            recent: _,
            carried: _,
        } = self;
        (
            enabled,
            purpose,
            recipient,
            effect,
            destination,
            path,
            methods,
            authentication,
            transport,
            verified_fields,
            protocol,
            files,
        )
            .serialize(out)
    }
}

pub(crate) struct Limits {
    pub(super) connect: Duration,
    pub(super) attempt: Duration,
    pub(super) request: usize,
    pub(super) response: usize,
    pub(super) redirects: u32,
    pub(super) per_minute: usize,
}

impl Config {
    /// Reach the partner of an earlier request under the rules of the active
    /// installation, including its shared request window. The caller has
    /// compared what both requests say. The approved binding of the earlier
    /// request still bounds an attempt.
    pub(crate) fn follow(&mut self, active: &Self, binding: BoundedU32<1, 60000>) {
        let attempt = active.attempt_timeout_milliseconds;
        *self = Self {
            carried: true,
            attempt_timeout_milliseconds: if attempt.get() < binding.get() {
                attempt
            } else {
                binding
            },
            ..active.clone()
        };
    }

    /// The lower limit applies to an earlier request. A new request that asks
    /// for more than the operator allows must be corrected instead.
    fn ceiling(&self, base: u32, requested: Option<u32>) -> Result<u32> {
        let value = requested.unwrap_or(base);
        require(self.carried || value <= base)?;
        Ok(value.min(base))
    }

    /// The field of each limit, what the operator allows and what the approved
    /// package asks for.
    fn limits(&self, m: &HttpMapping) -> [(&'static str, u32, Option<u32>); 6] {
        let l = m.limits.as_ref();
        [
            (
                "connectTimeoutMilliseconds",
                self.connect_timeout_milliseconds.get(),
                l.and_then(|v| v.connect_timeout_milliseconds)
                    .map(|n| n.get()),
            ),
            (
                "attemptTimeoutMilliseconds",
                self.attempt_timeout_milliseconds.get(),
                l.and_then(|v| v.attempt_timeout_milliseconds)
                    .map(|n| n.get()),
            ),
            (
                "maximumRedirects",
                self.maximum_redirects.map_or(0, |n| n.get()),
                Some(l.and_then(|v| v.maximum_redirects).map_or(0, |n| n.get())),
            ),
            (
                "maximumRequestBytes",
                self.maximum_request_bytes.get(),
                l.and_then(|v| v.maximum_request_bytes).map(|n| n.get()),
            ),
            (
                "maximumResponseBytes",
                self.maximum_response_bytes.get(),
                l.and_then(|v| v.maximum_response_bytes).map(|n| n.get()),
            ),
            (
                "maximumRequestsPerMinute",
                self.maximum_requests_per_minute.get(),
                l.and_then(|v| v.maximum_requests_per_minute)
                    .map(|n| n.get()),
            ),
        ]
    }

    /// The first limit below what the approved package asks for: its field,
    /// the value asked for and the value allowed.
    pub(crate) fn too_low(&self, m: &HttpMapping) -> Option<(&'static str, u32, u32)> {
        self.limits(m)
            .into_iter()
            .find_map(|(field, allowed, asked)| {
                let asked = asked.filter(|value| *value > allowed)?;
                Some((field, asked, allowed))
            })
    }

    pub(crate) fn unguarded_write(&self) -> bool {
        self.enabled && self.effect == Effect::Write && self.protocol.is_none()
    }

    pub(crate) fn allows_request(&self, op: &registry_flow_core::Operation) -> bool {
        self.enabled
            && op.purpose == self.purpose
            && op.recipient == self.recipient
            && self.verified_fields.is_empty()
            && (op.http.is_none() || op.direct_http().is_some())
    }
    pub(crate) fn protected(&self) -> bool {
        self.authentication == Authentication::Bearer
            && self.destination == Destination::Fixed
            && self.transport == DestinationTransport::VerifiedTls
    }

    pub(super) fn take_slot(&self, limit: usize) -> Result<()> {
        let mut recent = self
            .recent
            .lock()
            .map_err(|_poisoned_rate_limit| Error::Denied)?;
        let now = Instant::now();
        while recent
            .front()
            .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60))
        {
            recent.pop_front();
        }
        if recent.len() >= limit {
            return Err(Error::Unavailable);
        }
        recent.push_back(now);
        Ok(())
    }

    pub(super) fn roots(
        &self,
        resolver: &registry_platform_config::SecretResolver,
    ) -> Result<Vec<reqwest::Certificate>> {
        let Some(reference) = &self.ca_bundle_ref else {
            return Ok(Vec::new());
        };
        let pem = resolver
            .resolve_public_document_reference(reference)
            .map_err(|_unresolved_trust_bundle| Error::Denied)?;
        require(pem.expose_secret().len() <= http::MAXIMUM_TRUSTED_ROOT_CERTIFICATE_BUNDLE_BYTES)?;
        let roots = reqwest::Certificate::from_pem_bundle(pem.expose_secret())
            .map_err(|_invalid_trust_bundle| Error::Denied)?;
        require(!roots.is_empty() && roots.len() <= http::MAXIMUM_TRUSTED_ROOT_CERTIFICATES)?;
        Ok(roots)
    }

    pub(crate) fn check_origin(&self, url: &Url) -> Result<()> {
        require(url.path() == "/" && url.query().is_none())?;
        self.select(url)?;
        Ok(())
    }

    pub(crate) fn check(
        &self,
        m: &HttpMapping,
        inputs: &Fields,
        r: &Recovery,
        origin: Option<&Url>,
    ) -> Result<Limits> {
        let outputs = m
            .outputs()
            .map_err(|_invalid_response_mapping| Error::Incompatible)?;
        m.validate(inputs, &outputs, r)
            .map_err(|_invalid_http_mapping| Error::Incompatible)?;
        let private = self.network == Network::Private;
        self.allowed_private_cidrs
            .ranges()
            .map_err(|_invalid_private_ranges| Error::Denied)?;
        let tls = self.transport == DestinationTransport::VerifiedTls;
        require(
            self.enabled
                && Duration::from_millis(self.attempt_timeout_milliseconds.get().into())
                    <= destination::MAX_DESTINATION_OPERATION_TIMEOUT
                && self.effect == m.effect
                && self.destination == m.destination
                && self.path == m.path
                && !self.methods.is_empty()
                && self.methods.len() <= 32
                && self.methods.iter().all(|v| external::application_method(v))
                && m.method
                    .literal()
                    .is_none_or(|v| self.methods.len() == 1 && self.methods[0] == v)
                && (self.authentication == Authentication::None || self.protected())
                && (self.ca_bundle_ref.is_none() || tls && m.destination == Destination::Fixed)
                && private != self.allowed_private_cidrs.is_empty()
                && (tls
                    || private && self.transport == DestinationTransport::PrivateNetworkPlaintext)
                && (origin.is_some() == (self.destination == Destination::Fixed))
                && m.headers.keys().all(|k| {
                    destination::is_script_writable_request_header_name(k)
                        && (tls
                            || matches!(
                                k.to_ascii_lowercase().as_str(),
                                "accept" | "if-match" | "if-none-match" | "idempotency-key"
                            ))
                })
                && m.responses
                    .values()
                    .flat_map(|r| r.fields.values())
                    .filter_map(|f| f.header.as_deref())
                    .all(destination::is_script_visible_response_header_name),
        )?;
        if let Some(url) = origin {
            self.check_origin(url)?;
        }
        if let Some(p) = &self.protocol {
            let code = p.committed_status.get();
            let by_key = |path: &str| {
                external::valid_http_path(path, &Fields::new())
                    && path.split('/').filter(|s| *s == "{operationKey}").count() == 1
            };
            require(
                self.protected()
                    && r.method == Method::Lookup
                    && by_key(&p.lookup_path)
                    && by_key(&p.settlement_path)
                    && p.lookup_path != p.settlement_path
                    && self
                        .path
                        .as_ref()
                        .is_some_and(|s| s != &p.lookup_path && s != &p.settlement_path)
                    && !matches!(code, 202 | 204 | 205)
                    && m.responses.contains_key(&code.to_string())
                    && p.retired.valid()
                    && p.id_pointer.starts_with('/')
                    && external::valid_http_pointer(&p.id_pointer)
                    && !matches!(
                        p.id_pointer.as_str(),
                        "/requestKey" | "/requestDigest" | "/acceptanceId"
                    )
                    && p.retired.pointer != p.id_pointer
                    && m.responses
                        .keys()
                        .all(|k| k == &code.to_string() || matches!(k.as_str(), "409" | "202"))
                    && p.acceptance_seconds
                        .is_none_or(|t| t.get() <= r.window_seconds.get())
                    && match (&p.non_commit, m.responses.get("409")) {
                        (None, None) => true,
                        (Some(w), Some(rule)) => {
                            w.valid()
                                && w.pointer != p.id_pointer
                                && !(w.pointer == p.retired.pointer && w.equals == p.retired.equals)
                                && rule
                                    .when
                                    .as_ref()
                                    .is_some_and(|c| w.pointer == c.pointer && w.equals == c.equals)
                        }
                        _ => false,
                    },
            )?;
        } else {
            require(r.method != Method::Lookup)?;
        }
        let [connect, attempt, redirects, request, response, per_minute] = self
            .limits(m)
            .map(|(_, allowed, asked)| self.ceiling(allowed, asked));
        let (connect, attempt, redirects) = (connect?, attempt?, redirects?);
        let connect = if self.carried {
            connect.min(attempt)
        } else {
            connect
        };
        require(
            connect <= attempt
                && (redirects == 0
                    || m.effect == Effect::Read
                        && m.body.is_none()
                        && self.authentication == Authentication::None
                        && self
                            .methods
                            .iter()
                            .all(|s| matches!(s.as_str(), "GET" | "HEAD"))),
        )?;
        Ok(Limits {
            attempt: Duration::from_millis(attempt.into()),
            connect: Duration::from_millis(connect.into()),
            redirects,
            request: request? as usize,
            response: response? as usize,
            per_minute: per_minute? as usize,
        })
    }
}

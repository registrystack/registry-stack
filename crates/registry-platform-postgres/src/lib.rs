// SPDX-License-Identifier: Apache-2.0
//! The `tokio-postgres` side of the shared database transport check.
//!
//! `registry-platform-config` checks the database hosts and returns the
//! numeric addresses each was checked as. This crate builds the
//! `tokio_postgres::Config` that dials only those addresses, so the
//! configuration crate stays free of a PostgreSQL client.
//!
//! It also reads a database CA bundle into trust roots ([`pem_roots`]), the
//! one reading shared by every runtime, `rstack dev` and the `provision`
//! tools.

mod roots;

pub use roots::{pem_root_store, pem_roots, PemRootsError, MAX_PEM_ROOTS_BYTES};

#[cfg(unix)]
use std::path::PathBuf;
use std::{borrow::Cow, collections::HashSet, error::Error as _, net::IpAddr, time::Duration};

use percent_encoding::percent_decode_str;
use registry_platform_config::{
    check_database_hosts, CheckedHost, DatabaseConfig, DatabaseHost, DatabaseSslModePolicy,
    DatabaseTransport, DatabaseTransportError, DatabaseUrlError, DevelopmentWitness, HostResolver,
    PermittedTransport,
};
use tokio_postgres::config::Host;
use tokio_postgres::Config;

/// The port the driver uses for a host when the configuration names none.
const DEFAULT_PORT: u16 = 5432;

/// Default maximum runtime pool size for services that share a single PostgreSQL
/// instance without a higher explicit sizing requirement.
pub const DEFAULT_RUNTIME_POOL_MAX_SIZE: usize = 10;

/// Default TCP connect timeout applied by [`set_socket_defaults`] when the
/// connection string sets none.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default per-statement timeout for bounded runtime request pools.
pub const DEFAULT_STATEMENT_TIMEOUT: Duration = Duration::from_secs(30);

/// Default lock-wait timeout for bounded runtime request pools.
pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// Default idle-in-transaction timeout for bounded runtime request pools.
pub const DEFAULT_IDLE_IN_TRANSACTION_SESSION_TIMEOUT: Duration = Duration::from_secs(30);

/// Default server-side TCP keepalive idle interval (seconds) for runtime sessions.
pub const DEFAULT_SERVER_TCP_KEEPALIVES_IDLE_SECS: u32 = 60;

/// Default server-side TCP keepalive probe interval (seconds) for runtime sessions.
pub const DEFAULT_SERVER_TCP_KEEPALIVES_INTERVAL_SECS: u32 = 10;

/// Default server-side TCP keepalive retry count for runtime sessions.
pub const DEFAULT_SERVER_TCP_KEEPALIVES_COUNT: u32 = 6;

/// Default transaction-local `lock_timeout` for non-BReg schema migration runners.
pub const DEFAULT_MIGRATION_LOCK_TIMEOUT: &str = "5s";

/// SQL statement that applies [`DEFAULT_MIGRATION_LOCK_TIMEOUT`] to the current
/// migration transaction (`SET LOCAL`), without affecting other statements on the
/// connection.
#[must_use]
pub const fn migration_lock_timeout_sql() -> &'static str {
    "SET LOCAL lock_timeout = '5s'"
}

/// Session timeout defaults applied to bounded runtime request pools via
/// [`apply_runtime_session_options`].
///
/// Keep these timeouts strictly off migration, package-activation (such as
/// `CREATE INDEX`), provisioning, retention-sweep, and intentionally
/// long-running read connections; use [`set_socket_defaults`] alone there.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuntimeSessionTimeouts {
    pub statement_timeout: Option<Duration>,
    pub lock_timeout: Option<Duration>,
    pub idle_in_transaction_session_timeout: Option<Duration>,
}

impl RuntimeSessionTimeouts {
    /// Conservative runtime request-pool timeout defaults safe for small
    /// deployments that never override connection URL options.
    pub const DEFAULT: Self = Self {
        statement_timeout: Some(DEFAULT_STATEMENT_TIMEOUT),
        lock_timeout: Some(DEFAULT_LOCK_TIMEOUT),
        idle_in_transaction_session_timeout: Some(DEFAULT_IDLE_IN_TRANSACTION_SESSION_TIMEOUT),
    };
}

impl Default for RuntimeSessionTimeouts {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Bound socket waits on a silent or unreachable peer for stores that use the
/// driver's defaults. Safe for every connection kind (runtime request pools,
/// migrations, package activation, provisioning, and background sweeps): this
/// helper never sets PostgreSQL session statement or lock timeouts.
///
/// The driver reports the same idle time for an omitted value and an explicit
/// setting equal to its default. Both receive the store's shorter idle time.
pub fn set_socket_defaults(postgres: &mut Config) {
    if postgres.get_connect_timeout().is_none() {
        postgres.connect_timeout(DEFAULT_CONNECT_TIMEOUT);
    }
    if postgres.get_keepalives_idle() == Config::new().get_keepalives_idle() {
        postgres.keepalives_idle(Duration::from_secs(15));
    }
    if postgres.get_keepalives_interval().is_none() {
        postgres.keepalives_interval(Duration::from_secs(5));
    }
    if postgres.get_keepalives_retries().is_none() {
        postgres.keepalives_retries(3);
    }
    if postgres.get_tcp_user_timeout().is_none() {
        postgres.tcp_user_timeout(Duration::from_secs(30));
    }
}

/// Apply bounded runtime request-pool session options (`statement_timeout`,
/// `lock_timeout`, `idle_in_transaction_session_timeout`, server-side TCP
/// keepalives, and `TimeZone=UTC`) via PostgreSQL startup `options`.
///
/// Any `-c ...` / `--...` options already present on `postgres` are preserved
/// verbatim, and any parameter key the caller explicitly supplied (matched
/// ASCII case-insensitively) is never overwritten.
///
/// Do not call this on migration, package-activation, provisioning, retention,
/// or intentionally long-running read connections; call [`set_socket_defaults`]
/// alone on those connections.
pub fn apply_runtime_session_options(postgres: &mut Config, defaults: RuntimeSessionTimeouts) {
    let existing = postgres.get_options().map(str::trim).unwrap_or("");
    let present = present_option_keys(existing);

    let mut additions: Vec<String> = Vec::with_capacity(7);
    let mut push_if_absent = |key: &str, value: String| {
        if !present.contains(&key.to_ascii_lowercase()) {
            additions.push(format!("-c {key}={value}"));
        }
    };

    if let Some(timeout) = defaults.statement_timeout {
        push_if_absent("statement_timeout", format_pg_timeout(timeout));
    }
    if let Some(timeout) = defaults.lock_timeout {
        push_if_absent("lock_timeout", format_pg_timeout(timeout));
    }
    if let Some(timeout) = defaults.idle_in_transaction_session_timeout {
        push_if_absent(
            "idle_in_transaction_session_timeout",
            format_pg_timeout(timeout),
        );
    }
    push_if_absent(
        "tcp_keepalives_idle",
        DEFAULT_SERVER_TCP_KEEPALIVES_IDLE_SECS.to_string(),
    );
    push_if_absent(
        "tcp_keepalives_interval",
        DEFAULT_SERVER_TCP_KEEPALIVES_INTERVAL_SECS.to_string(),
    );
    push_if_absent(
        "tcp_keepalives_count",
        DEFAULT_SERVER_TCP_KEEPALIVES_COUNT.to_string(),
    );
    push_if_absent("TimeZone", "UTC".to_owned());

    if additions.is_empty() {
        return;
    }

    let combined = if existing.is_empty() {
        additions.join(" ")
    } else {
        format!("{existing} {}", additions.join(" "))
    };
    postgres.options(&combined);
}

/// Convenience helper for bounded runtime request pools: applies
/// [`set_socket_defaults`] and [`apply_runtime_session_options`] with
/// [`RuntimeSessionTimeouts::DEFAULT`].
///
/// Never call this on migration, package-activation, provisioning, retention,
/// or intentionally long-running read connections; use [`set_socket_defaults`]
/// alone there.
pub fn set_runtime_session_defaults(postgres: &mut Config) {
    set_socket_defaults(postgres);
    apply_runtime_session_options(postgres, RuntimeSessionTimeouts::DEFAULT);
}

/// Deterministic, product- and scope-isolated 64-bit PostgreSQL advisory lock
/// key derived from the domain-separated SHA-256 digest of `(product, scope,
/// label)`.
///
/// Use this to avoid cross-product or cross-schema advisory lock collisions
/// when multiple products or deployments share one PostgreSQL server.
#[must_use]
pub fn scoped_advisory_lock_key(product: &str, scope: &str, label: &str) -> i64 {
    const DOMAIN: &[u8] = b"registry-platform-postgres:advisory-lock:v1\0";
    let mut input =
        Vec::with_capacity(DOMAIN.len() + 24 + product.len() + scope.len() + label.len());
    input.extend_from_slice(DOMAIN);
    for part in [product, scope, label] {
        input.extend_from_slice(&(part.len() as u64).to_be_bytes());
        input.extend_from_slice(part.as_bytes());
    }
    let digest = sha256(&input);
    let mut first_eight = [0_u8; 8];
    first_eight.copy_from_slice(&digest[..8]);
    i64::from_be_bytes(first_eight)
}

fn format_pg_timeout(duration: Duration) -> String {
    if duration.is_zero() {
        return "0ms".to_owned();
    }
    let millis = duration
        .as_nanos()
        .div_ceil(1_000_000)
        .min(u128::from(i32::MAX as u32));
    if millis.is_multiple_of(1_000) {
        format!("{}s", millis / 1_000)
    } else {
        format!("{millis}ms")
    }
}

/// Collect ASCII-lowercased GUC parameter names already set in a PostgreSQL
/// startup `options` string (`-c key=value`, `-ckey=value`, or `--key=value`),
/// tokenizing whitespace and backslash escapes as PostgreSQL's `pg_split_opts`
/// does.
fn present_option_keys(options: &str) -> HashSet<String> {
    let tokens = split_pg_options(options);
    let mut keys = HashSet::new();
    let mut index = 0;
    while index < tokens.len() {
        let token = &tokens[index];
        if token == "-c" {
            if let Some(next) = tokens.get(index + 1) {
                if let Some((key, _)) = next.split_once('=') {
                    if !key.is_empty() {
                        keys.insert(key.to_ascii_lowercase());
                    }
                }
                index += 2;
                continue;
            }
        } else if let Some(rest) = token.strip_prefix("-c") {
            if let Some((key, _)) = rest.split_once('=') {
                if !key.is_empty() {
                    keys.insert(key.to_ascii_lowercase());
                }
            }
        } else if let Some(rest) = token.strip_prefix("--") {
            if let Some((key, _)) = rest.split_once('=') {
                if !key.is_empty() {
                    keys.insert(key.to_ascii_lowercase());
                }
            }
        }
        index += 1;
    }
    keys
}

fn split_pg_options(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut chars = input.chars().peekable();
    loop {
        while chars
            .next_if(|ch| matches!(ch, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c'))
            .is_some()
        {}
        if chars.peek().is_none() {
            break;
        }
        let mut token = String::new();
        while let Some(ch) = chars.next() {
            if matches!(ch, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c') {
                break;
            }
            if ch == '\\' {
                if let Some(escaped) = chars.next() {
                    token.push(escaped);
                }
            } else {
                token.push(ch);
            }
        }
        tokens.push(token);
    }
    tokens
}

/// Pure-Rust FIPS 180-4 SHA-256 for deterministic advisory lock key derivation
/// without adding a crate dependency to `registry-platform-postgres`.
fn sha256(message: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    let mut state: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (message.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((message.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(message);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.chunks_exact(64) {
        let mut w = [0_u32; 64];
        for (index, word) in block.chunks_exact(4).enumerate() {
            w[index] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        for (slot, delta) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(delta);
        }
    }

    let mut out = [0_u8; 32];
    for (chunk, word) in out.chunks_exact_mut(4).zip(state) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Parse a runtime's connection string for the transport it will use.
pub fn parse_runtime_url(
    input: &str,
    database: &DatabaseConfig,
    witness: Option<&DevelopmentWitness>,
) -> Result<Config, DatabaseTransportError> {
    let transport = database.declared_transport(witness)?;
    if transport == DatabaseTransport::VerifiedTls {
        return parse_database_url(input, true);
    }
    parse_connection_string(input, DatabaseSslModePolicy::Plaintext).map_err(Into::into)
}

/// Parse a PostgreSQL connection string without exposing values in errors.
/// Set `verified_tls` only when the caller uses a connector that verifies the
/// server certificate chain and hostname. In a URL, `verify-full` then maps
/// to the driver's required TLS mode while retaining the original hostname.
pub fn parse_database_url(
    input: &str,
    verified_tls: bool,
) -> Result<Config, DatabaseTransportError> {
    let policy = if !verified_tls {
        DatabaseSslModePolicy::DriverModes
    } else if is_postgres_url(input) {
        DatabaseSslModePolicy::VerifiedUrl
    } else {
        DatabaseSslModePolicy::VerifiedKeywords
    };
    parse_connection_string(input, policy).map_err(Into::into)
}

fn is_postgres_url(input: &str) -> bool {
    input.starts_with("postgres://") || input.starts_with("postgresql://")
}

fn parse_connection_string(
    input: &str,
    policy: DatabaseSslModePolicy,
) -> Result<Config, DatabaseUrlError> {
    let plaintext = policy == DatabaseSslModePolicy::Plaintext;
    let input = if is_postgres_url(input) {
        normalize_sslmode(input, policy)?
    } else {
        if plaintext && keyword_requests_tls(input) {
            return Err(DatabaseUrlError::SslModeTransportMismatch);
        }
        Cow::Borrowed(input)
    };
    let config = input.parse::<Config>().map_err(|error| {
        if error
            .source()
            .is_some_and(|cause| cause.to_string() == "invalid value for option `sslmode`")
        {
            DatabaseUrlError::UnsupportedSslMode(policy)
        } else {
            DatabaseUrlError::Invalid
        }
    })?;
    if plaintext && config.get_ssl_mode() == tokio_postgres::config::SslMode::Require {
        return Err(DatabaseUrlError::SslModeTransportMismatch);
    }
    Ok(config)
}

/// Scan keyword values before the driver collapses repeats by last value.
/// Quoting and backslash escapes keep password or option text out of the scan.
fn keyword_requests_tls(input: &str) -> bool {
    let mut chars = input.chars().peekable();
    loop {
        while chars.next_if(|ch| ch.is_whitespace()).is_some() {}
        if chars.peek().is_none() {
            return false;
        }
        let mut key = String::new();
        while let Some(ch) = chars.next_if(|ch| !ch.is_whitespace() && *ch != '=') {
            key.push(ch);
        }
        while chars.next_if(|ch| ch.is_whitespace()).is_some() {}
        if chars.next() != Some('=') {
            return false;
        }
        while chars.next_if(|ch| ch.is_whitespace()).is_some() {}
        let quoted = chars.next_if_eq(&'\'').is_some();
        let mut mode = String::new();
        while let Some(ch) = chars.next_if(|ch| {
            if quoted {
                *ch != '\''
            } else {
                !ch.is_whitespace()
            }
        }) {
            let decoded = if ch == '\\' { chars.next() } else { Some(ch) };
            if key == "sslmode" {
                mode.extend(decoded);
            }
        }
        if quoted && chars.next() != Some('\'') {
            return false;
        }
        if key == "sslmode" && matches!(mode.as_str(), "require" | "verify-full") {
            return true;
        }
    }
}

fn normalize_sslmode(
    input: &str,
    policy: DatabaseSslModePolicy,
) -> Result<Cow<'_, str>, DatabaseUrlError> {
    // Match the driver's first-at-sign rule for userinfo. Preserve the raw
    // spelling of every field except the sslmode value we translate.
    let authority = input.find('@').map_or(0, |index| index + 1);
    let Some(offset) = input[authority..].find('?') else {
        return Ok(Cow::Borrowed(input));
    };
    let (endpoint, query) = input.split_at(authority + offset + 1);
    let mut translated = false;
    let mut seen = false;
    let pairs = query
        .split('&')
        .map(|pair| {
            let Some((key, value)) = pair.split_once('=') else {
                return Ok(pair);
            };
            if percent_decode_str(key).decode_utf8().as_deref() != Ok("sslmode") {
                return Ok(pair);
            }
            let mode = percent_decode_str(value).decode_utf8();
            if policy == DatabaseSslModePolicy::Plaintext
                && matches!(mode.as_deref(), Ok("require" | "verify-full"))
            {
                return Err(DatabaseUrlError::SslModeTransportMismatch);
            }
            if seen && (translated || mode.as_deref() == Ok("verify-full")) {
                return Err(DatabaseUrlError::DuplicateSslMode);
            }
            seen = true;
            match mode.as_deref() {
                Ok("disable" | "prefer" | "require") => Ok(pair),
                Ok("verify-full") if policy == DatabaseSslModePolicy::VerifiedUrl => {
                    translated = true;
                    Ok("sslmode=require")
                }
                _ => Err(DatabaseUrlError::UnsupportedSslMode(policy)),
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    if translated {
        Ok(Cow::Owned(format!("{endpoint}{}", pairs.join("&"))))
    } else {
        Ok(Cow::Borrowed(input))
    }
}

/// Check every host and `hostaddr` of a parsed PostgreSQL configuration, as
/// [`DatabaseConfig::permitted_transport`] does, with the host names looked
/// up by `resolve`, and return the transport with the configuration the pool
/// hands to the driver. A runtime passes
/// [`registry_platform_config::resolve_database_host`] as `resolve`.
///
/// Under a plaintext transport every TCP host becomes one entry for each
/// numeric address it was checked as, each with the host's port, so the
/// driver never resolves a name again. An authored `hostaddr` is dialled as
/// written, Unix socket hosts are kept as they are, and every other setting
/// is carried over. Under `verified-tls` the configuration is returned
/// unchanged: certificate verification needs the name.
pub fn postgres_connection(
    config: &DatabaseConfig,
    postgres: Config,
    witness: Option<&DevelopmentWitness>,
    resolve: &HostResolver,
) -> Result<(DatabaseTransport, Config), DatabaseTransportError> {
    let permitted =
        config.permitted_transport_with_resolver(&database_hosts(&postgres), witness, resolve)?;
    let pinned = pinned(&permitted, postgres)?;
    Ok((permitted.transport, pinned))
}

/// Check a parsed PostgreSQL configuration under `loopback-plaintext` and
/// return the configuration that dials only the checked loopback addresses,
/// as [`postgres_connection`] does. For a constructor that holds no runtime
/// database block and allows plaintext only to an explicit local host.
pub fn loopback_postgres_connection(
    postgres: Config,
    resolve: &HostResolver,
) -> Result<Config, DatabaseTransportError> {
    connection_for_transport(postgres, DatabaseTransport::LoopbackPlaintext, resolve)
}

/// Pin a PostgreSQL administrator configuration for an explicitly selected
/// private development attachment. Only the development runner uses this
/// entry point. Product runtimes use [`postgres_connection`] with a loaded
/// database block and its posture witness.
pub fn private_development_postgres_connection(
    postgres: Config,
    resolve: &dyn Fn(&str) -> std::io::Result<Vec<IpAddr>>,
) -> Result<Config, DatabaseTransportError> {
    connection_for_transport(
        postgres,
        DatabaseTransport::PrivateNetworkPlaintext,
        resolve,
    )
}

fn connection_for_transport(
    postgres: Config,
    transport: DatabaseTransport,
    resolve: &dyn Fn(&str) -> std::io::Result<Vec<IpAddr>>,
) -> Result<Config, DatabaseTransportError> {
    let permitted = check_database_hosts(transport, &database_hosts(&postgres), resolve)?;
    pinned(&permitted, postgres)
}

/// Every host and `hostaddr` of `postgres`, in that order. The driver dials a
/// `hostaddr` in preference to the host at the same position, so both lists
/// are checked.
fn database_hosts(postgres: &Config) -> Vec<DatabaseHost> {
    postgres
        .get_hosts()
        .iter()
        .map(|host| match host {
            Host::Tcp(name) => DatabaseHost::Tcp(name.clone()),
            #[cfg(unix)]
            Host::Unix(_) => DatabaseHost::Unix,
        })
        .chain(
            postgres
                .get_hostaddrs()
                .iter()
                .map(|address| DatabaseHost::Tcp(address.to_string())),
        )
        .collect()
}

/// `postgres` rewritten to dial what `permitted` checked, or unchanged when
/// nothing was checked.
fn pinned(
    permitted: &PermittedTransport,
    postgres: Config,
) -> Result<Config, DatabaseTransportError> {
    let Some(checked) = &permitted.checked else {
        return Ok(postgres);
    };
    match targets(&postgres, checked) {
        Layout::Targets(targets) => Ok(pin(&postgres, targets)),
        Layout::RefusedByDriver => Ok(postgres),
        Layout::Bracketed(address) => Err(DatabaseTransportError::BracketedHost(address)),
        Layout::Unmatched => Err(DatabaseTransportError::HostMismatch(permitted.transport)),
    }
}

/// One connection target the driver tries, in order.
enum Target {
    Address(IpAddr, u16),
    #[cfg(unix)]
    Socket(PathBuf, u16),
}

enum Layout {
    /// Every target the driver tries, in its order.
    Targets(Vec<Target>),
    /// A host, `hostaddr` and port layout the driver refuses before it
    /// dials anything, so the configuration is handed on for the driver to
    /// refuse.
    RefusedByDriver,
    /// Every host the driver dials is an IP literal in brackets. The URL
    /// parser strips the brackets of an authority, the keyword parser keeps
    /// them, and the driver then looks the bracketed text up as a name,
    /// which fails, and moves on to the next host. The first such literal
    /// is named.
    Bracketed(IpAddr),
    /// The checked entries do not match the hosts they were checked for.
    Unmatched,
}

/// The targets of `postgres` with every TCP host replaced by its checked
/// addresses. `checked` holds one entry for each host followed by one for
/// each `hostaddr`, as the check received them. The driver tries position
/// `i` at the `hostaddr` there when there is one, else at the host there, on
/// the port there, the only port, or 5432.
fn targets(postgres: &Config, checked: &[CheckedHost]) -> Layout {
    let hosts = postgres.get_hosts();
    let addresses = postgres.get_hostaddrs();
    let ports = postgres.get_ports();
    if !hosts.is_empty() && !addresses.is_empty() && hosts.len() != addresses.len() {
        return Layout::RefusedByDriver;
    }
    let count = hosts.len().max(addresses.len());
    if ports.len() > 1 && ports.len() != count {
        return Layout::RefusedByDriver;
    }
    if checked.len() != hosts.len() + addresses.len() {
        return Layout::Unmatched;
    }
    let mut targets = Vec::new();
    let mut bracketed = None;
    for position in 0..count {
        let port = ports
            .get(position)
            .or_else(|| ports.first())
            .copied()
            .unwrap_or(DEFAULT_PORT);
        if addresses.is_empty() {
            if let Some(Host::Tcp(name)) = hosts.get(position) {
                // The driver fails this entry and tries the next, so the
                // entry is dropped and the others keep their order and ports.
                if let Some(address) = bracketed_ip(name) {
                    bracketed.get_or_insert(address);
                    continue;
                }
            }
        }
        let dialled = if addresses.is_empty() {
            (&checked[position], hosts.get(position))
        } else {
            (&checked[hosts.len() + position], None)
        };
        match dialled {
            (CheckedHost::Tcp(checked_addresses), _) => targets.extend(
                checked_addresses
                    .iter()
                    .map(|address| Target::Address(*address, port)),
            ),
            #[cfg(unix)]
            (CheckedHost::Unix, Some(Host::Unix(path))) => {
                targets.push(Target::Socket(path.clone(), port));
            }
            (CheckedHost::Unix, _) => return Layout::Unmatched,
        }
    }
    match bracketed {
        Some(address) if targets.is_empty() => Layout::Bracketed(address),
        _ => Layout::Targets(targets),
    }
}

/// The IP address in a host written as `[address]`.
fn bracketed_ip(host: &str) -> Option<IpAddr> {
    host.strip_prefix('[')?.strip_suffix(']')?.parse().ok()
}

/// A copy of `postgres` that dials `targets` alone.
fn pin(postgres: &Config, targets: Vec<Target>) -> Config {
    let mut pinned = without_hosts(postgres);
    #[cfg(unix)]
    let with_socket = targets
        .iter()
        .any(|target| matches!(target, Target::Socket(..)));
    #[cfg(not(unix))]
    let with_socket = false;
    for target in targets {
        match target {
            // The driver pairs each `hostaddr` with the host at the same
            // position, so beside a socket an address is written as a numeric
            // host, which the driver parses without a lookup.
            Target::Address(address, port) if with_socket => {
                pinned.host(address.to_string()).port(port);
            }
            Target::Address(address, port) => {
                pinned.hostaddr(address).port(port);
            }
            #[cfg(unix)]
            Target::Socket(path, port) => {
                pinned.host_path(path).port(port);
            }
        }
    }
    pinned
}

/// A copy of `postgres` with no host, `hostaddr` or port.
fn without_hosts(postgres: &Config) -> Config {
    let mut copy = Config::new();
    if let Some(user) = postgres.get_user() {
        copy.user(user);
    }
    if let Some(password) = postgres.get_password() {
        copy.password(password);
    }
    if let Some(dbname) = postgres.get_dbname() {
        copy.dbname(dbname);
    }
    if let Some(options) = postgres.get_options() {
        copy.options(options);
    }
    if let Some(application_name) = postgres.get_application_name() {
        copy.application_name(application_name);
    }
    if let Some(timeout) = postgres.get_connect_timeout() {
        copy.connect_timeout(*timeout);
    }
    if let Some(timeout) = postgres.get_tcp_user_timeout() {
        copy.tcp_user_timeout(*timeout);
    }
    if let Some(interval) = postgres.get_keepalives_interval() {
        copy.keepalives_interval(interval);
    }
    if let Some(retries) = postgres.get_keepalives_retries() {
        copy.keepalives_retries(retries);
    }
    copy.ssl_mode(postgres.get_ssl_mode())
        .ssl_negotiation(postgres.get_ssl_negotiation())
        .keepalives(postgres.get_keepalives())
        .keepalives_idle(postgres.get_keepalives_idle())
        .target_session_attrs(postgres.get_target_session_attrs())
        .channel_binding(postgres.get_channel_binding())
        .load_balance_hosts(postgres.get_load_balance_hosts());
    copy
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::str::FromStr;

    use tokio_postgres::config::Host;
    use tokio_postgres::Config;

    use registry_platform_config::{
        DatabaseConfig, DatabaseTransport, DatabaseTransportError, DeclaredPosture,
        DevelopmentWitness, LoadedRuntimeConfig, Posture, PostureSource, RuntimeConfigLoader,
        RuntimeEnvelope,
    };

    #[test]
    fn plaintext_rejects_urls_that_request_tls() {
        let database = DatabaseConfig {
            runtime_url_ref: "secret:file/runtime".to_owned(),
            migration_url_ref: "secret:file/migration".to_owned(),
            ca_bundle_ref: None,
            transport: Some(
                registry_platform_config::Gated::everywhere(DatabaseTransport::LoopbackPlaintext)
                    .unwrap(),
            ),
        };
        for url in [
            "postgresql://app@localhost/db?sslmode=require",
            "postgresql://app@localhost/db?sslmode=verify-full",
            "postgresql://app@localhost/db?sslmode=require&sslmode=disable",
            "host=localhost user=app dbname=db sslmode='require'",
            r"host=localhost user=app dbname=db sslmode=re\quire sslmode=disable",
        ] {
            let error = super::parse_runtime_url(url, &database, None)
                .unwrap_err()
                .at_url(registry_platform_config::DatabaseMember::MigrationUrl);
            assert_eq!(error.database_pointer(), "/database/migrationUrlRef");
            assert_eq!(error.code(), "platform.database.sslmode-transport-mismatch");
            assert!(error.to_string().contains("sslmode disagrees"));
        }
        let url = "host=localhost user=app dbname=db password='x sslmode=require'";
        assert!(super::parse_runtime_url(url, &database, None).is_ok());
    }

    #[test]
    fn verify_full_requires_verified_tls_and_preserves_the_server_name() {
        let url = "postgresql://app:synthetic%2Bpassword@db.example/registry?application_name=a+b&hostaddr=127.0.0.1&%73slmode=verify%2Dfull";
        let config = super::parse_database_url(url, true).unwrap();
        assert_eq!(
            config.get_ssl_mode(),
            tokio_postgres::config::SslMode::Require
        );
        assert!(matches!(config.get_hosts(), [Host::Tcp(host)] if host == "db.example"));
        assert_eq!(
            config.get_hostaddrs(),
            &["127.0.0.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            config.get_password(),
            Some(b"synthetic+password".as_slice())
        );
        assert_eq!(config.get_application_name(), Some("a+b"));

        let error = super::parse_database_url(url, false).unwrap_err();
        assert_eq!(error.code(), "platform.database.unsupported-sslmode");
    }

    #[test]
    fn verify_full_cannot_be_overridden_by_another_sslmode() {
        let error = super::parse_database_url(
            "postgresql://app@db.example/registry?sslmode=verify-full&%73slmode=disable",
            true,
        )
        .unwrap_err();
        assert_eq!(error.code(), "platform.database.duplicate-sslmode");
    }

    #[test]
    fn sslmode_errors_do_not_expose_connection_values() {
        for input in [
            "postgresql://app:secret-sentinel@db.example/registry?sslmode=verify-ca",
            "postgresql://app:secret-sentinel@db.example/registry?sslmode=secret-sentinel",
            "host=db.example password='secret-sentinel' sslmode='secret-sentinel'",
            "host=db.example password='secret-sentinel' sslmode=allow",
        ] {
            let error = super::parse_database_url(input, true).unwrap_err();
            assert_eq!(error.code(), "platform.database.unsupported-sslmode");
            let display = error.to_string();
            assert!(display.contains("sslmode") && display.contains("require"));
            assert!(!format!("{error:?} {error}").contains("secret-sentinel"));
        }
    }

    use super::postgres_connection;

    const ENVELOPE: RuntimeEnvelope = RuntimeEnvelope {
        api_version: "registry.registrystack.org/example-runtime/v1alpha1",
        kind: "ExampleRuntimeConfig",
    };

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Example {
        database: DatabaseConfig,
    }

    /// A runtime file holding only a database block, loaded by a process
    /// that declared development.
    fn load(transport: Option<&str>) -> LoadedRuntimeConfig<Example> {
        let mut text = String::from(
            "apiVersion: registry.registrystack.org/example-runtime/v1alpha1\n\
             kind: ExampleRuntimeConfig\n\
             database:\n  runtimeUrlRef: secret:env/DB_RUNTIME\n  \
             migrationUrlRef: secret:env/DB_MIGRATION\n",
        );
        if let Some(transport) = transport {
            text.push_str(&format!("  transport: {transport}\n"));
        }
        let declared = DeclaredPosture {
            posture: Posture::Development,
            source: PostureSource::Flag,
        };
        RuntimeConfigLoader::new(ENVELOPE, declared)
            .parse_str(&text, |_| None)
            .unwrap()
    }

    /// The witness a configuration that declares development receives.
    fn development_witness() -> DevelopmentWitness {
        load(None)
            .development
            .expect("a development declaration yields a witness")
    }

    fn database(transport: Option<&str>) -> DatabaseConfig {
        load(transport).config.database
    }

    fn resolve(name: &str) -> std::io::Result<Vec<IpAddr>> {
        match name {
            "localhost" => Ok(vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ]),
            _ => Err(std::io::Error::other("no such name")),
        }
    }

    fn loopback(url: &str) -> (DatabaseTransport, Config) {
        postgres_connection(
            &database(Some("loopback-plaintext")),
            Config::from_str(url).unwrap(),
            None,
            &resolve,
        )
        .unwrap()
    }

    #[test]
    fn a_loopback_name_becomes_one_numeric_hostaddr_per_checked_address() {
        let (transport, pinned) = loopback("postgresql://app@localhost:5433/registry");
        assert_eq!(transport, DatabaseTransport::LoopbackPlaintext);
        assert_eq!(pinned.get_hosts(), &[] as &[Host]);
        assert_eq!(
            pinned.get_hostaddrs(),
            &[
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            ]
        );
        assert_eq!(pinned.get_ports(), &[5433, 5433]);
    }

    #[test]
    fn socket_defaults_bound_silent_connections_and_preserve_custom_settings() {
        use std::time::Duration;

        let mut config = Config::new();
        super::set_socket_defaults(&mut config);
        assert_eq!(config.get_connect_timeout(), Some(&Duration::from_secs(5)));
        assert_eq!(config.get_keepalives_idle(), Duration::from_secs(15));
        assert_eq!(
            config.get_keepalives_interval(),
            Some(Duration::from_secs(5))
        );
        assert_eq!(config.get_keepalives_retries(), Some(3));
        assert_eq!(
            config.get_tcp_user_timeout(),
            Some(&Duration::from_secs(30))
        );
        assert_eq!(
            config.get_options(),
            None,
            "socket defaults must stay separate from runtime session timeouts"
        );

        let mut custom = Config::from_str(
            "connect_timeout=7 keepalives_idle=60 keepalives_interval=11 keepalives_retries=4 tcp_user_timeout=9000",
        )
        .unwrap();
        let original = custom.clone();
        super::set_socket_defaults(&mut custom);
        assert_eq!(custom, original);
    }

    #[test]
    fn runtime_session_options_apply_defaults_and_preserve_caller_overrides() {
        use std::time::Duration;

        let mut config = Config::new();
        super::apply_runtime_session_options(&mut config, super::RuntimeSessionTimeouts::DEFAULT);
        assert_eq!(
            config.get_options(),
            Some(
                "-c statement_timeout=30s -c lock_timeout=5s \
                 -c idle_in_transaction_session_timeout=30s \
                 -c tcp_keepalives_idle=60 -c tcp_keepalives_interval=10 \
                 -c tcp_keepalives_count=6 -c TimeZone=UTC"
            )
        );

        // Caller-supplied options (including case-insensitive GUC keys, `-c key=val`,
        // `-ckey=val`, `--key=val`, and unrelated options like `search_path`) are
        // preserved verbatim and never overwritten.
        let mut custom = Config::from_str(
            "options='-c search_path=app -c STATEMENT_TIMEOUT=12s --lock_timeout=2s \
             -ctimezone=Europe/Paris -c tcp_keepalives_idle=90'",
        )
        .unwrap();
        super::apply_runtime_session_options(&mut custom, super::RuntimeSessionTimeouts::DEFAULT);
        assert_eq!(
            custom.get_options(),
            Some(
                "-c search_path=app -c STATEMENT_TIMEOUT=12s --lock_timeout=2s \
                 -ctimezone=Europe/Paris -c tcp_keepalives_idle=90 \
                 -c idle_in_transaction_session_timeout=30s \
                 -c tcp_keepalives_interval=10 -c tcp_keepalives_count=6"
            )
        );

        // Sub-second, fractional-millisecond, zero, and omitted timeouts format cleanly.
        let mut custom_timeouts = Config::new();
        super::apply_runtime_session_options(
            &mut custom_timeouts,
            super::RuntimeSessionTimeouts {
                statement_timeout: Some(Duration::from_millis(2_500)),
                lock_timeout: Some(Duration::from_micros(500)),
                idle_in_transaction_session_timeout: None,
            },
        );
        assert_eq!(
            custom_timeouts.get_options(),
            Some(
                "-c statement_timeout=2500ms -c lock_timeout=1ms \
                 -c tcp_keepalives_idle=60 -c tcp_keepalives_interval=10 \
                 -c tcp_keepalives_count=6 -c TimeZone=UTC"
            )
        );

        // When every default key is already set, options stay byte-identical.
        let mut complete = Config::from_str(
            "options='-c statement_timeout=0 -c lock_timeout=0 \
             -c idle_in_transaction_session_timeout=0 \
             -c tcp_keepalives_idle=30 -c tcp_keepalives_interval=5 \
             -c tcp_keepalives_count=3 -c TimeZone=UTC'",
        )
        .unwrap();
        let before = complete.clone();
        super::apply_runtime_session_options(&mut complete, super::RuntimeSessionTimeouts::DEFAULT);
        assert_eq!(complete, before);
    }

    #[test]
    fn runtime_session_defaults_combines_socket_and_session_options() {
        use std::time::Duration;

        let mut config = Config::new();
        super::set_runtime_session_defaults(&mut config);
        assert_eq!(config.get_connect_timeout(), Some(&Duration::from_secs(5)));
        assert_eq!(config.get_keepalives_idle(), Duration::from_secs(15));
        assert_eq!(
            config.get_tcp_user_timeout(),
            Some(&Duration::from_secs(30))
        );
        let options = config.get_options().expect("runtime options set");
        assert!(options.contains("-c statement_timeout=30s"));
        assert!(options.contains("-c lock_timeout=5s"));
        assert!(options.contains("-c idle_in_transaction_session_timeout=30s"));
        assert!(options.contains("-c tcp_keepalives_idle=60"));
        assert!(options.contains("-c TimeZone=UTC"));
        assert_eq!(super::DEFAULT_RUNTIME_POOL_MAX_SIZE, 10);
        assert_eq!(super::DEFAULT_MIGRATION_LOCK_TIMEOUT, "5s");
        assert_eq!(
            super::migration_lock_timeout_sql(),
            "SET LOCAL lock_timeout = '5s'"
        );
    }

    #[test]
    fn sha256_matches_nist_vectors_and_scoped_advisory_lock_key_isolates_components() {
        let hex = |bytes: [u8; 32]| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        assert_eq!(
            hex(super::sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(super::sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(super::sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        let key = super::scoped_advisory_lock_key("casework", "public", "migrations");
        assert_eq!(
            key,
            super::scoped_advisory_lock_key("casework", "public", "migrations")
        );
        assert_ne!(
            key,
            super::scoped_advisory_lock_key("scheduling", "public", "migrations")
        );
        assert_ne!(
            key,
            super::scoped_advisory_lock_key("casework", "tenant_a", "migrations")
        );
        assert_ne!(
            key,
            super::scoped_advisory_lock_key("casework", "public", "sweeper")
        );
        // Length-prefixed encoding prevents boundary collisions across components.
        assert_ne!(
            super::scoped_advisory_lock_key("ab", "c", "d"),
            super::scoped_advisory_lock_key("a", "bc", "d")
        );
        assert_ne!(
            super::scoped_advisory_lock_key("a:b", "c", "d"),
            super::scoped_advisory_lock_key("a", "b:c", "d")
        );
    }

    #[test]
    fn every_other_setting_survives_the_pin() {
        let settings = "user=app password=secret dbname=registry options='-c search_path=app' \
             application_name=registry connect_timeout=7 tcp_user_timeout=9 keepalives=0 \
             keepalives_idle=30 keepalives_interval=11 keepalives_retries=4 \
             target_session_attrs=read-write channel_binding=require load_balance_hosts=random \
             sslmode=disable";
        let (_, pinned) = loopback(&format!("host=localhost port=5433 {settings}"));
        let expected =
            Config::from_str(&format!("hostaddr=127.0.0.1,::1 port=5433,5433 {settings}")).unwrap();
        assert_eq!(pinned, expected);
    }

    // `Host::Unix` exists on Unix targets only.
    #[cfg(unix)]
    #[test]
    fn a_socket_beside_a_name_keeps_its_place_and_its_port() {
        let (_, pinned) = loopback(
            "host=/run/postgresql,localhost,127.0.0.2 port=5432,5433,5434 user=app dbname=registry",
        );
        assert_eq!(
            pinned.get_hosts(),
            &[
                Host::Unix("/run/postgresql".into()),
                Host::Tcp("127.0.0.1".to_owned()),
                Host::Tcp("::1".to_owned()),
                Host::Tcp("127.0.0.2".to_owned()),
            ]
        );
        assert_eq!(pinned.get_hostaddrs(), &[] as &[IpAddr]);
        assert_eq!(pinned.get_ports(), &[5432, 5433, 5433, 5434]);
    }

    #[test]
    fn an_authored_hostaddr_is_dialled_as_checked_and_its_name_is_not_expanded() {
        let (_, pinned) = loopback("host=localhost hostaddr=127.0.0.3 user=app dbname=registry");
        assert_eq!(pinned.get_hosts(), &[] as &[Host]);
        assert_eq!(
            pinned.get_hostaddrs(),
            &[IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3))]
        );
        assert_eq!(pinned.get_ports(), &[5432]);
    }

    #[test]
    fn an_authored_non_loopback_hostaddr_is_refused() {
        let answer = postgres_connection(
            &database(Some("loopback-plaintext")),
            Config::from_str("host=localhost hostaddr=10.0.0.5 user=app dbname=registry").unwrap(),
            None,
            &resolve,
        );
        assert_eq!(
            answer.map(|(transport, _)| transport),
            Err(DatabaseTransportError::HostMismatch(
                DatabaseTransport::LoopbackPlaintext
            ))
        );
    }

    #[test]
    fn a_bracketed_keyword_host_the_driver_would_dial_is_refused_by_name() {
        let error = postgres_connection(
            &database(Some("loopback-plaintext")),
            Config::from_str("host=[::1] port=5433 user=app dbname=registry").unwrap(),
            None,
            &resolve,
        )
        .unwrap_err();
        assert_eq!(error.code(), "platform.database.bracketed-host");
        assert!(error.to_string().contains("[::1]"), "{error}");
        assert!(
            error.suggested_action().contains("without brackets"),
            "{}",
            error.suggested_action()
        );
    }

    #[test]
    fn a_bracketed_keyword_host_is_skipped_and_the_hosts_beside_it_keep_their_ports() {
        // The driver fails the bracketed entry and tries the next one, so
        // the pin drops that entry and keeps the others in order.
        for url in [
            "host=[::1],127.0.0.1 port=5433,5432 user=app dbname=registry",
            "host=127.0.0.1,[::1] port=5432,5433 user=app dbname=registry",
        ] {
            let (_, pinned) = loopback(url);
            assert_eq!(pinned.get_hosts(), &[] as &[Host], "{url}");
            assert_eq!(
                pinned.get_hostaddrs(),
                &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                "{url}"
            );
            assert_eq!(pinned.get_ports(), &[5432], "{url}");
        }
        let error = postgres_connection(
            &database(Some("loopback-plaintext")),
            Config::from_str("host=[::1],[::1] port=5433,5434 user=app dbname=registry").unwrap(),
            None,
            &resolve,
        )
        .unwrap_err();
        assert_eq!(error.code(), "platform.database.bracketed-host");
        assert!(error.to_string().contains("[::1]"), "{error}");
    }

    #[test]
    fn a_bracketed_ipv4_keyword_host_is_skipped_like_a_bracketed_ipv6_host() {
        let witness = development_witness();
        let private = |url: &str| {
            postgres_connection(
                &database(Some("private-network-plaintext")),
                Config::from_str(url).unwrap(),
                Some(&witness),
                &resolve,
            )
        };
        let error = private("host=[127.0.0.1] port=5433 user=app dbname=registry").unwrap_err();
        assert_eq!(error.code(), "platform.database.bracketed-host");
        assert!(error.to_string().contains("[127.0.0.1]"), "{error}");
        let (_, pinned) =
            private("host=[10.0.0.4],127.0.0.1 port=5433,5432 user=app dbname=registry").unwrap();
        assert_eq!(pinned.get_hosts(), &[] as &[Host]);
        assert_eq!(pinned.get_hostaddrs(), &[IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        assert_eq!(pinned.get_ports(), &[5432]);
        // The driver dials the authored hostaddr, never the host beside it.
        let (_, pinned) =
            private("host=[127.0.0.1] hostaddr=10.0.0.2 port=5433 user=app dbname=registry")
                .unwrap();
        assert_eq!(
            pinned.get_hostaddrs(),
            &[IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]
        );
        // Loopback plaintext already refuses the bracketed IPv4 spelling.
        let error = postgres_connection(
            &database(Some("loopback-plaintext")),
            Config::from_str("host=[127.0.0.1] port=5433 user=app dbname=registry").unwrap(),
            None,
            &resolve,
        )
        .unwrap_err();
        assert_eq!(error.code(), "platform.database.bracketed-host");
    }

    #[test]
    fn a_bracketed_url_authority_and_a_bracketed_host_beside_a_hostaddr_still_connect() {
        // The URL parser strips the brackets of an IPv6 authority.
        let (_, pinned) = loopback("postgresql://app@[::1]:5433/registry");
        assert_eq!(pinned.get_hosts(), &[] as &[Host]);
        assert_eq!(pinned.get_hostaddrs(), &[IpAddr::V6(Ipv6Addr::LOCALHOST)]);
        assert_eq!(pinned.get_ports(), &[5433]);
        // The driver dials the authored hostaddr, never the host beside it.
        let (_, pinned) =
            loopback("host=[::1] hostaddr=127.0.0.3 port=5433 user=app dbname=registry");
        assert_eq!(pinned.get_hosts(), &[] as &[Host]);
        assert_eq!(
            pinned.get_hostaddrs(),
            &[IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3))]
        );
    }

    #[test]
    fn the_loopback_helper_pins_a_loopback_name_and_refuses_any_other_host() {
        let pinned = super::loopback_postgres_connection(
            Config::from_str("postgresql://app@localhost:5433/registry").unwrap(),
            &resolve,
        )
        .unwrap();
        assert_eq!(pinned.get_hosts(), &[] as &[Host]);
        assert_eq!(
            pinned.get_hostaddrs(),
            &[
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            ]
        );
        for url in [
            "postgresql://app@10.0.0.5/registry",
            "host=localhost hostaddr=10.0.0.5 user=app dbname=registry",
        ] {
            assert_eq!(
                super::loopback_postgres_connection(Config::from_str(url).unwrap(), &resolve),
                Err(DatabaseTransportError::HostMismatch(
                    DatabaseTransport::LoopbackPlaintext
                )),
                "{url}"
            );
        }
    }

    #[test]
    fn a_layout_the_driver_refuses_is_left_for_the_driver_to_refuse() {
        // Two hosts and one hostaddr: the driver refuses this before it dials
        // anything, so the configuration is handed on as written.
        let url = "host=localhost,127.0.0.1 hostaddr=127.0.0.1 user=app dbname=registry";
        let (_, pinned) = loopback(url);
        assert_eq!(pinned, Config::from_str(url).unwrap());
    }

    #[test]
    fn verified_tls_keeps_the_name_and_resolves_nothing() {
        let never = |name: &str| -> std::io::Result<Vec<IpAddr>> {
            panic!("verified-tls looked up {name}");
        };
        let url = "postgresql://app@db.example.com:5433/registry?sslmode=require";
        let (transport, config) = postgres_connection(
            &database(None),
            Config::from_str(url).unwrap(),
            None,
            &never,
        )
        .unwrap();
        assert_eq!(transport, DatabaseTransport::VerifiedTls);
        assert_eq!(config, Config::from_str(url).unwrap());
    }
}

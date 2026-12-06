// SPDX-License-Identifier: Apache-2.0

//! An address the gateway binds or reaches: `unix:<absolute path>` or
//! `<host>:<port>`.
//!
//! The Unix form names a socket file by its absolute path. The socket form
//! names a host and a port: the host is an IPv4 address, an IPv6 address in
//! brackets, or a host name. A bare path is not an address.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use registry_platform_yaml::Invalid;
use serde::{Deserialize, Deserializer};

/// The prefix of the Unix form.
const UNIX_PREFIX: &str = "unix:";
/// The longest Unix socket path, in bytes: it fits the socket address of
/// every platform the gateway runs on.
pub(crate) const MAXIMUM_UNIX_PATH_BYTES: usize = 100;
/// The longest host name, in bytes.
const MAXIMUM_HOST_NAME_BYTES: usize = 253;

pub(crate) fn door_sockets_overlap(left: SocketAddr, right: SocketAddr) -> bool {
    let left_ip = left.ip().to_canonical();
    let right_ip = right.ip().to_canonical();
    left.port() == right.port()
        && (left_ip == right_ip || left_ip.is_unspecified() || right_ip.is_unspecified())
}

/// An address the gateway binds or reaches: `unix:<absolute path>` or
/// `<host>:<port>`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GatewayAddress {
    text: String,
    form: Form,
}

/// The two forms of an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressForm<'a> {
    /// A Unix socket, by its absolute path.
    Unix(&'a str),
    /// A host, without brackets, and a port.
    Socket(&'a str, u16),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Form {
    /// A Unix socket, by its absolute path.
    Unix(String),
    /// A host and a port. The host is written without brackets.
    Socket { host: String, port: u16 },
}

impl GatewayAddress {
    pub fn new(text: impl Into<String>) -> Result<Self, Invalid> {
        let text = text.into();
        let form = if let Some(path) = text.strip_prefix(UNIX_PREFIX) {
            unix_path(path).then(|| Form::Unix(path.to_owned()))
        } else {
            socket(&text)
        };
        form.map(|form| Self { text, form }).ok_or_else(|| {
            Invalid::expected(
                "unix: followed by an absolute path of at most 100 visible ASCII characters \
                 without an empty, . or .. segment, or a host and a port, such as \
                 127.0.0.1:8130, [::1]:8130 or functions:8080",
                "Write the address as unix:<absolute path> or <host>:<port>.",
            )
        })
    }

    /// The value as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The address's form, with its parts.
    #[must_use]
    pub fn form(&self) -> AddressForm<'_> {
        match &self.form {
            Form::Unix(path) => AddressForm::Unix(path),
            Form::Socket { host, port } => AddressForm::Socket(host, *port),
        }
    }

    /// The socket file's path, for the Unix form.
    #[must_use]
    pub fn unix_path(&self) -> Option<&str> {
        match &self.form {
            Form::Unix(path) => Some(path),
            Form::Socket { .. } => None,
        }
    }

    /// The host, without brackets, and the port, for the socket form.
    #[must_use]
    pub fn host_port(&self) -> Option<(&str, u16)> {
        match &self.form {
            Form::Unix(_) => None,
            Form::Socket { host, port } => Some((host, *port)),
        }
    }

    /// The socket address, for the socket form with a numeric host.
    #[must_use]
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        let (host, port) = self.host_port()?;
        host.parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, port))
    }
}

impl<'de> Deserialize<'de> for GatewayAddress {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::new(text).map_err(Invalid::into_error)
    }
}

/// An absolute path of at most 100 visible ASCII bytes, without an empty,
/// `.` or `..` segment.
fn unix_path(path: &str) -> bool {
    path.len() <= MAXIMUM_UNIX_PATH_BYTES
        && path.bytes().all(|byte| byte.is_ascii_graphic())
        && path.strip_prefix('/').is_some_and(|rest| {
            rest.split('/')
                .all(|segment| !matches!(segment, "" | "." | ".."))
        })
}

/// `<host>:<port>`: an IPv4 address, an IPv6 address in brackets or a host
/// name, and a decimal port from 1 to 65535 without a leading zero.
fn socket(text: &str) -> Option<Form> {
    let (host, port) = text.rsplit_once(':')?;
    if port.starts_with('0') || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let port = port.parse::<u16>().ok().filter(|port| *port != 0)?;
    let host = if let Some(inner) = host.strip_prefix('[') {
        inner
            .strip_suffix(']')
            .filter(|inner| inner.parse::<Ipv6Addr>().is_ok())?
    } else if (1..=MAXIMUM_HOST_NAME_BYTES).contains(&host.len())
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        host
    } else {
        return None;
    };
    Some(Form::Socket {
        host: host.to_owned(),
        port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Option<GatewayAddress> {
        GatewayAddress::new(text).ok()
    }

    #[test]
    fn the_unix_form_is_an_absolute_path() {
        let address = read("unix:/run/registry/doors/functions.sock").expect("accepted");
        assert_eq!(
            address.unix_path(),
            Some("/run/registry/doors/functions.sock")
        );
        assert_eq!(address.host_port(), None);
        assert_eq!(address.socket_addr(), None);
        assert_eq!(address.as_str(), "unix:/run/registry/doors/functions.sock");
        let longest = format!("unix:/{}", "a".repeat(99));
        assert!(read(&longest).is_some());
        for refused in [
            "unix:",
            "unix:/",
            "unix:run/registry.sock",
            "unix:/run//registry.sock",
            "unix:/run/registry/",
            "unix:/run/./registry.sock",
            "unix:/run/../registry.sock",
            "unix:/run/..",
            "unix:/run/regi stry.sock",
            "unix:/run/régistry.sock",
            "unix:80",
            "/run/registry.sock",
            "UNIX:/run/registry.sock",
        ] {
            assert!(read(refused).is_none(), "{refused}");
        }
        assert!(read(&format!("unix:/{}", "a".repeat(100))).is_none());
    }

    #[test]
    fn the_socket_form_is_a_host_and_a_port() {
        let address = read("127.0.0.1:8130").expect("accepted");
        assert_eq!(address.host_port(), Some(("127.0.0.1", 8130)));
        assert_eq!(
            address.socket_addr(),
            Some(SocketAddr::from(([127, 0, 0, 1], 8130)))
        );
        assert_eq!(address.unix_path(), None);
        let address = read("[::1]:8130").expect("accepted");
        assert_eq!(address.host_port(), Some(("::1", 8130)));
        assert_eq!(address.socket_addr(), "[::1]:8130".parse().ok());
        let address = read("functions:8080").expect("accepted");
        assert_eq!(address.host_port(), Some(("functions", 8080)));
        assert_eq!(address.socket_addr(), None);
        for accepted in [
            "0.0.0.0:1",
            "10.0.0.5:65535",
            "[::ffff:10.0.0.5]:8130",
            "[2001:db8::1]:8130",
            "[1:2:3:4:5:6:7:8]:8130",
            "[1:2:3:4:5:6:7::]:8130",
            "[::2:3:4:5:6:7:8]:8130",
            "function-host.internal:8080",
            "function_host:8080",
        ] {
            assert!(read(accepted).is_some(), "{accepted}");
        }
        for refused in [
            "127.0.0.1",
            "127.0.0.1:",
            "127.0.0.1:0",
            "127.0.0.1:08130",
            "127.0.0.1:65536",
            "127.0.0.1:+80",
            ":8130",
            "::1:8130",
            "[::1:8130",
            "[:::1]:8130",
            "[1.2.3.4::]:8130",
            "[fe80::1%eth0]:8130",
            "host name:8080",
            "host/name:8080",
        ] {
            assert!(read(refused).is_none(), "{refused}");
        }
        assert!(read(&format!("{}:80", "a".repeat(253))).is_some());
        assert!(read(&format!("{}:80", "a".repeat(254))).is_none());
    }

    #[test]
    fn a_dotted_host_that_is_not_an_address_is_a_host_name() {
        let address = read("127.000.0.1:8130").expect("accepted");
        assert!("127.000.0.1".parse::<std::net::Ipv4Addr>().is_err());
        assert_eq!(address.socket_addr(), None);
    }
}
